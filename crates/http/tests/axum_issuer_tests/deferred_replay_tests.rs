// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Replays TLC deferred observations through the HTTP route and ready store.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;

use axum::http::StatusCode;
use axum::Router;
use openid4vci_http::{issuer_router, AxumIssuerState};
use openid4vci_issuer::{DeferredStore, InMemoryDeferredStore, IssuerStatus};
use serde::Deserialize;
use serde_json::Value;

use super::{
    deferred_record, parts, poll, GrantValidator, ReadyResolver, RouteTestError, TestTime,
    OTHER_TOKEN, OWNER_CLAIM, OWNER_TOKEN,
};

const TRACE: &str = include_str!("../fixtures/formal/DeferredIssuanceReplay.json");
const CAPACITY_PROBE: &str = "deferred-replay-capacity-probe";

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Operation {
    Ready,
    Poll,
    Final,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Input {
    #[serde(rename = "")]
    None,
    Owner,
    Other,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Decision {
    #[serde(rename = "")]
    None,
    Ready,
    Pending,
    Unauthorized,
    Delivered,
    Rejected,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    scenario: String,
    step: u64,
    now: u64,
    operation: Operation,
    input: Input,
    decision: Decision,
    expiry: u64,
    ready: u8,
    consumed: u8,
}

#[tokio::test]
async fn tlc_deferred_issuance_traces_match_the_rust_store() -> Result<(), RouteTestError> {
    let observations: Vec<Observation> =
        serde_json::from_str(TRACE).map_err(|_| RouteTestError::Json)?;
    assert!(!observations.is_empty());
    for trace in observations.chunk_by(|left, right| left.scenario == right.scenario) {
        let replay = DeferredReplay::new()?;
        for row in trace {
            replay.step(row).await?;
        }
        assert_eq!(
            trace.last().ok_or(RouteTestError::Json)?.operation,
            Operation::Final
        );
    }
    Ok(())
}

struct DeferredReplay {
    router: Router,
    resolver: Arc<ReadyResolver>,
}

impl DeferredReplay {
    fn new() -> Result<Self, RouteTestError> {
        let resolver = Arc::new(ReadyResolver {
            store: Arc::new(
                InMemoryDeferredStore::with_max_entries(1).map_err(|_| RouteTestError::State)?,
            ),
            clock: Arc::new(TestTime(AtomicI64::new(0))),
            pending: AtomicBool::new(true),
            calls: AtomicUsize::new(0),
            claims: AtomicUsize::new(0),
        });
        let mut configuration = parts()?;
        configuration.access_token_validator = Arc::new(GrantValidator);
        configuration.clock = resolver.clock.clone();
        configuration.deferred_issuer = resolver.clone();
        Ok(Self {
            router: issuer_router(
                AxumIssuerState::new(configuration).map_err(|_| RouteTestError::State)?,
            ),
            resolver,
        })
    }

    async fn step(&self, row: &Observation) -> Result<(), RouteTestError> {
        let now = i64::try_from(row.now).map_err(|_| RouteTestError::State)?;
        assert!(now >= self.resolver.clock.0.swap(now, Ordering::SeqCst));
        match row.operation {
            Operation::Ready => {
                assert_eq!(row.input, Input::None);
                assert_eq!(row.decision, Decision::Ready);
                assert_eq!(row.ready, 1);
                self.resolver
                    .store
                    .put(OWNER_CLAIM, deferred_record()?, row.now, row.expiry)
                    .map_err(|_| RouteTestError::State)?;
                self.resolver.pending.store(false, Ordering::SeqCst);
            }
            Operation::Poll => self.assert_poll(row).await?,
            Operation::Final => {
                assert_eq!(row.input, Input::None);
                assert_eq!(row.decision, Decision::None);
                let probe_expiry = row.now.checked_add(1).ok_or(RouteTestError::State)?;
                let capacity = self.resolver.store.put(
                    CAPACITY_PROBE,
                    deferred_record()?,
                    row.now,
                    probe_expiry,
                );
                let occupied = match capacity {
                    Ok(()) => false,
                    Err(error) => {
                        assert_eq!(error.status(), IssuerStatus::StorageUnavailable);
                        true
                    }
                };
                assert_eq!(
                    u8::from(occupied),
                    row.ready,
                    "{} final occupied capacity",
                    row.scenario
                );
                // Observe availability through the same atomic take used by
                // the resolver. This probe runs after the final modeled poll.
                let ready = match self.resolver.store.take(OWNER_CLAIM, row.now) {
                    Ok(_) => true,
                    Err(error) => {
                        assert_eq!(error.status(), IssuerStatus::InvalidTransaction);
                        false
                    }
                };
                assert_eq!(
                    u8::from(ready),
                    row.ready,
                    "{} final availability",
                    row.scenario
                );
            }
        }
        assert_eq!(
            self.resolver.claims.load(Ordering::SeqCst),
            usize::from(row.consumed),
            "{} step {} successful store claims",
            row.scenario,
            row.step,
        );
        Ok(())
    }

    async fn assert_poll(&self, row: &Observation) -> Result<(), RouteTestError> {
        let token = match row.input {
            Input::Owner => OWNER_TOKEN,
            Input::Other => OTHER_TOKEN,
            Input::None => return Err(RouteTestError::Json),
        };
        let before = self.resolver.calls.load(Ordering::SeqCst);
        let (status, body) = poll(self.router.clone(), token, OWNER_CLAIM).await?;
        let decision = poll_decision(status, &body)?;
        assert_eq!(decision, row.decision, "{} step {}", row.scenario, row.step);
        assert_eq!(
            self.resolver.calls.load(Ordering::SeqCst),
            before + usize::from(decision != Decision::Unauthorized),
            "{} step {} resolver calls",
            row.scenario,
            row.step,
        );
        Ok(())
    }
}

fn poll_decision(status: StatusCode, body: &Value) -> Result<Decision, RouteTestError> {
    let decision = match status {
        StatusCode::ACCEPTED => {
            assert_eq!(
                body.get("transaction_id").and_then(Value::as_str),
                Some(OWNER_CLAIM)
            );
            Decision::Pending
        }
        StatusCode::OK => {
            assert_eq!(
                body["credentials"][0]["credential"].as_str(),
                Some("credential")
            );
            Decision::Delivered
        }
        StatusCode::FORBIDDEN => {
            assert_eq!(
                body.get("error").and_then(Value::as_str),
                Some("insufficient_scope")
            );
            Decision::Unauthorized
        }
        StatusCode::BAD_REQUEST => {
            assert_eq!(
                body.get("error").and_then(Value::as_str),
                Some("invalid_transaction_id")
            );
            Decision::Rejected
        }
        _ => return Err(RouteTestError::Response),
    };
    Ok(decision)
}
