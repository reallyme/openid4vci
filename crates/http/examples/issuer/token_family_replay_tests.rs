// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Replays model schedules at the atomic token-family store boundary.

use std::sync::Arc;

use openid4vci_http::{OAuthHttpError, OAuthHttpErrorReason, OAuthHttpResult};
use serde::Deserialize;
use thiserror::Error;

use super::exchange_token_tests::code_record;
use super::store_authorization_state::{AccessTokenRecord, CodeRecord, RefreshTokenRecord};
use super::store_token_families::inspect_token_store_tests::CodeSlot;
use super::store_token_families::{ClaimedCode, RefreshGrant, TokenFamilyStore};
use super::token_retention_tests::TestClock;

const DEADLINE_TRACE: &str =
    include_str!("../../tests/fixtures/formal/OAuthCodePublicationDeadlineReplay.json");
const RETENTION_TRACE: &str =
    include_str!("../../tests/fixtures/formal/OAuthCodeRetentionReplay.json");
const REVOCATION_TRACE: &str =
    include_str!("../../tests/fixtures/formal/OAuthReplayRevocationReplay.json");
const CODES: [&str; 2] = ["replay-code", "replay-control-code"];
const PAIR_TOKENS: [(&str, &str); 2] = [
    ("replay-access", "replay-refresh"),
    ("replay-second-access", "replay-second-refresh"),
];
const REFRESHED_ACCESS: [&str; 2] = ["replay-refreshed-access", "replay-later-access"];
const REPLAY_EPOCH_UNIX: u64 = 10_000;
const ACCESS_LIFETIME: u64 = 2;
const REFRESH_LIFETIME: u64 = 3;

#[derive(Clone, Copy)]
enum Model {
    Publication,
    Retention,
    Revocation,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Operation {
    Claim,
    Abandon,
    PublishPair,
    LoadRefresh,
    PublishRefresh,
    Replay,
    Collect,
    Final,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Actor {
    #[serde(rename = "")]
    None,
    First,
    Second,
}

impl Actor {
    fn index(self) -> Result<usize, ReplayError> {
        match self {
            Self::First => Ok(0),
            Self::Second => Ok(1),
            Self::None => Err(ReplayError::Fixture),
        }
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Decision {
    #[serde(rename = "")]
    None,
    Accepted,
    Rejected,
    Unchanged,
    Collected,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    scenario: String,
    step: u64,
    now: u64,
    operation: Operation,
    input: Actor,
    decision: Decision,
    first_code: CodeSlot,
    second_code: CodeSlot,
    first_access: u8,
    first_refresh: u8,
    first_refreshed_access: u8,
    second_refreshed_access: u8,
    second_access: u8,
    second_refresh: u8,
    access_entries: usize,
    refresh_entries: usize,
}

#[derive(Debug, Error)]
enum ReplayError {
    #[error("invalid token family replay fixture")]
    Fixture,
    #[error("invalid token family replay clock instant")]
    Clock,
    #[error(transparent)]
    Store(#[from] OAuthHttpError),
}

#[test]
fn tlc_token_family_publication_traces() -> Result<(), ReplayError> {
    replay_traces(Model::Publication, DEADLINE_TRACE)
}

#[test]
fn tlc_token_family_retention_traces() -> Result<(), ReplayError> {
    replay_traces(Model::Retention, RETENTION_TRACE)
}

#[test]
fn tlc_token_family_revocation_traces() -> Result<(), ReplayError> {
    replay_traces(Model::Revocation, REVOCATION_TRACE)
}

fn replay_traces(model: Model, fixture: &str) -> Result<(), ReplayError> {
    let observations: Vec<Observation> =
        serde_json::from_str(fixture).map_err(|_| ReplayError::Fixture)?;
    assert!(!observations.is_empty());
    for trace in observations.chunk_by(|left, right| left.scenario == right.scenario) {
        let mut replay = TokenFamilyReplay::new(model)?;
        for row in trace {
            replay.step(row)?;
        }
        assert_eq!(
            trace.last().ok_or(ReplayError::Fixture)?.operation,
            Operation::Final
        );
    }
    Ok(())
}

struct TokenFamilyReplay {
    model: Model,
    store: TokenFamilyStore,
    clock: Arc<TestClock>,
    claims: [Option<ClaimedCode>; 2],
    refresh_grants: [Option<RefreshGrant>; 2],
}

impl TokenFamilyReplay {
    fn new(model: Model) -> Result<Self, ReplayError> {
        let clock = Arc::new(TestClock::default());
        clock.set(REPLAY_EPOCH_UNIX)?;
        let mut replay = Self {
            model,
            store: TokenFamilyStore::new(clock.clone()),
            clock,
            claims: [None, None],
            refresh_grants: [None, None],
        };
        if matches!(model, Model::Retention) {
            // The retention model starts with the original claim in flight.
            replay.claim(0, REPLAY_EPOCH_UNIX)?;
        }
        Ok(replay)
    }

    fn step(&mut self, row: &Observation) -> Result<(), ReplayError> {
        let now = after(REPLAY_EPOCH_UNIX, row.now)?;
        self.clock.set(now)?;
        let decision = match row.operation {
            Operation::Claim => {
                self.claim(row.input.index()?, now)?;
                Decision::Accepted
            }
            Operation::Abandon => {
                drop(
                    self.claims[row.input.index()?]
                        .take()
                        .ok_or(ReplayError::Fixture)?,
                );
                Decision::Accepted
            }
            Operation::PublishPair => self.publish_pair(row.input.index()?, now)?,
            Operation::LoadRefresh => {
                let grant = self.store.load_refresh(PAIR_TOKENS[0].1)?;
                assert!(self.refresh_grants[row.input.index()?]
                    .replace(grant)
                    .is_none());
                Decision::Accepted
            }
            Operation::PublishRefresh => self.publish_refresh(row.input.index()?, now)?,
            Operation::Replay => {
                grant_decision(self.store.take_code(self.code(row.input.index()?)))?
            }
            Operation::Collect => self.collect()?,
            Operation::Final => Decision::None,
        };
        assert_eq!(decision, row.decision, "{} step {}", row.scenario, row.step);
        self.check_snapshot(row)
    }

    fn code(&self, actor: usize) -> &'static str {
        // Publication's two workers keep distinct handles to the same digest.
        // The revocation replay uses a distinct digest as an unaffected control.
        if matches!(self.model, Model::Publication) {
            CODES[0]
        } else {
            CODES[actor]
        }
    }

    fn claim(&mut self, actor: usize, now: u64) -> Result<(), ReplayError> {
        let code = self.code(actor);
        let mut record = code_record();
        record.expires_at = after(now, 1)?;
        self.store.insert_code(code, record)?;
        let claim = self.store.take_code(code)?;
        assert!(self.claims[actor].replace(claim).is_none());
        Ok(())
    }

    fn publish_pair(&self, actor: usize, now: u64) -> Result<Decision, ReplayError> {
        let claim = self.claims[actor].as_ref().ok_or(ReplayError::Fixture)?;
        let (access_token, refresh_token) = PAIR_TOKENS[actor];
        let refresh = RefreshTokenRecord {
            client_id: claim.record.client_id.clone(),
            attested_client_id: claim.record.attested_client_id.clone(),
            client_instance_key_thumbprint: claim.record.client_instance_key_thumbprint.clone(),
            credential_authorizations: claim.record.credential_authorizations.clone(),
            expires_at: after(now, REFRESH_LIFETIME)?,
        };
        let access = access_record(&claim.record, now)?;
        grant_decision(
            self.store
                .publish_pair(claim, access_token, access, refresh_token, refresh),
        )
    }

    fn publish_refresh(&self, actor: usize, now: u64) -> Result<Decision, ReplayError> {
        let grant = self.refresh_grants[actor]
            .as_ref()
            .ok_or(ReplayError::Fixture)?;
        let original = self.claims[0].as_ref().ok_or(ReplayError::Fixture)?;
        let access = access_record(&original.record, now)?;
        grant_decision(self.store.publish_refresh(
            PAIR_TOKENS[0].1,
            grant,
            REFRESHED_ACCESS[actor],
            access,
        ))
    }

    fn collect(&self) -> OAuthHttpResult<Decision> {
        let before = self.store.token_family_snapshot(CODES)?;
        self.store.collect_consumed_codes()?;
        let after = self.store.token_family_snapshot(CODES)?;
        Ok(if before.slots == after.slots {
            Decision::Unchanged
        } else {
            Decision::Collected
        })
    }

    fn check_snapshot(&self, row: &Observation) -> Result<(), ReplayError> {
        let snapshot = self.store.token_family_snapshot(CODES)?;
        let (first, second) = (&snapshot.slots[0], &snapshot.slots[1]);
        assert_eq!(
            (first, second),
            (&row.first_code, &row.second_code),
            "{} step {} code slots",
            row.scenario,
            row.step
        );
        assert_eq!(
            (snapshot.access_entries, snapshot.refresh_entries),
            (row.access_entries, row.refresh_entries),
            "{} step {} index entries",
            row.scenario,
            row.step
        );
        let access = |token| {
            accepted(
                self.store.with_access(token, |_| Ok(())),
                OAuthHttpErrorReason::InvalidDpopProof,
            )
        };
        let refresh = |token| {
            accepted(
                self.store.load_refresh(token),
                OAuthHttpErrorReason::InvalidGrant,
            )
        };
        let actual = [
            access(PAIR_TOKENS[0].0)?,
            refresh(PAIR_TOKENS[0].1)?,
            access(REFRESHED_ACCESS[0])?,
            access(REFRESHED_ACCESS[1])?,
            access(PAIR_TOKENS[1].0)?,
            refresh(PAIR_TOKENS[1].1)?,
        ]
        .map(u8::from);
        let expected = [
            row.first_access,
            row.first_refresh,
            row.first_refreshed_access,
            row.second_refreshed_access,
            row.second_access,
            row.second_refresh,
        ];
        assert_eq!(
            actual, expected,
            "{} step {} token usability",
            row.scenario, row.step
        );
        Ok(())
    }
}

fn after(now: u64, seconds: u64) -> Result<u64, ReplayError> {
    now.checked_add(seconds).ok_or(ReplayError::Clock)
}

fn access_record(record: &CodeRecord, now: u64) -> Result<AccessTokenRecord, ReplayError> {
    Ok(AccessTokenRecord {
        dpop_jkt: "replay-test-binding".to_owned(),
        attested_client_id: record.attested_client_id.clone(),
        credential_authorizations: record.credential_authorizations.clone(),
        expires_at: after(now, ACCESS_LIFETIME)?,
    })
}

fn accepted<T>(
    result: OAuthHttpResult<T>,
    denied: OAuthHttpErrorReason,
) -> Result<bool, ReplayError> {
    match result {
        Ok(_) => Ok(true),
        Err(error) if error.reason == denied => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn grant_decision<T>(result: OAuthHttpResult<T>) -> Result<Decision, ReplayError> {
    Ok(if accepted(result, OAuthHttpErrorReason::InvalidGrant)? {
        Decision::Accepted
    } else {
        Decision::Rejected
    })
}
