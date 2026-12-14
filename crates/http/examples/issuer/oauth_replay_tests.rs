// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Replays TLC observations through the conformance issuer's OAuth stores.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use openid4vci_http::{
    parse_oauth_form, Clock, OAuthAuthorizationServer, OAuthHttpError, OAuthHttpErrorReason,
    TokenResponse,
};
use serde::Deserialize;
use thiserror::Error;
use zeroize::Zeroizing;

use super::exchange_token_tests::{code_record, valid_dpop, VERIFIER};
use super::run::{
    AUTHORIZATION_CODE_EXPIRES_IN_SECONDS, AUTHORIZATION_COMPLETE_QUERY, OIDF_USER_REJECT_QUERY,
};
use super::store_authorization_state::{
    AuthenticatedClient, ExampleOAuthAuthorizationServer, ParRecord,
};
use super::store_token_families::TokenFamilyStore;

const TRACE: &str = include_str!("../../tests/fixtures/formal/OAuthRedemptionReplay.json");
const REQUEST_URI: &str = "urn:ietf:params:oauth:request_uri:store-replay";
const CALLBACK: &str = "https://wallet.example/callback";
const WRONG_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXj";
const REPLAY_EPOCH_UNIX: u64 = 10_000;

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Operation {
    Par,
    Code,
    Final,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Input {
    #[serde(rename = "")]
    None,
    Preview,
    Allow,
    Deny,
    WrongClient,
    Valid,
    WrongVerifier,
    MissingVerifier,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Decision {
    #[serde(rename = "")]
    None,
    Previewed,
    Denied,
    Rejected,
    IssuedCode,
    Failed,
    IssuedToken,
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
    par_used: u8,
    code_created: u8,
    code_available: u8,
    par_expiry: u64,
    code_deadline: u64,
    token_issued: u8,
}

#[derive(Debug, Error)]
enum ReplayError {
    #[error("invalid OAuth replay fixture")]
    Fixture,
    #[error("invalid OAuth replay clock instant")]
    Clock,
    #[error("missing or unavailable replay store state")]
    State,
    #[error("unexpected OAuth replay response")]
    Response,
    #[error(transparent)]
    OAuth(#[from] OAuthHttpError),
}

#[test]
fn tlc_oauth_redemption_traces_match_the_rust_stores() -> Result<(), ReplayError> {
    let observations: Vec<Observation> =
        serde_json::from_str(TRACE).map_err(|_| ReplayError::Fixture)?;
    assert!(!observations.is_empty());
    for trace in observations.chunk_by(|left, right| left.scenario == right.scenario) {
        let mut replay = OAuthReplay::new(trace.first().ok_or(ReplayError::Fixture)?.par_expiry)?;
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

struct OAuthReplay {
    server: ExampleOAuthAuthorizationServer,
    clock: Arc<ReplayClock>,
    client_id: String,
    client: AuthenticatedClient,
    code: Option<Zeroizing<String>>,
    code_expiry: Option<u64>,
    token: Option<TokenResponse>,
}

impl OAuthReplay {
    fn new(par_expiry: u64) -> Result<Self, ReplayError> {
        let seed = code_record();
        let clock = Arc::new(ReplayClock(AtomicI64::new(0)));
        let mut server = ExampleOAuthAuthorizationServer::new(
            "https://issuer.example/".to_owned(),
            "https://issuer.example/".to_owned(),
        );
        server.tokens = TokenFamilyStore::new(clock.clone());
        for client in [seed.client_id.as_str(), "wallet-2"] {
            server.register_redirect_uri(client.to_owned(), CALLBACK.to_owned())?;
        }
        server
            .par_records
            .lock()
            .map_err(|_| ReplayError::State)?
            .insert(
                REQUEST_URI.to_owned(),
                ParRecord {
                    client_id: seed.client_id.clone(),
                    attested_client_id: seed.attested_client_id.clone(),
                    client_instance_key_thumbprint: seed.client_instance_key_thumbprint.clone(),
                    redirect_uri: CALLBACK.to_owned(),
                    state: None,
                    code_challenge: seed.code_challenge.clone(),
                    dpop_jkt: seed.dpop_jkt.clone(),
                    credential_authorizations: seed.credential_authorizations.clone(),
                    expires_at: unix_time(par_expiry)?,
                    used: false,
                },
            );
        Ok(Self {
            server,
            clock,
            client_id: seed.client_id.clone(),
            client: AuthenticatedClient {
                client_id: seed.attested_client_id.clone(),
                instance_key_thumbprint: seed.client_instance_key_thumbprint.clone(),
            },
            code: None,
            code_expiry: None,
            token: None,
        })
    }

    fn step(&mut self, row: &Observation) -> Result<(), ReplayError> {
        // PAR ticks are relative to a nonzero Unix epoch. The code exchange
        // preserves the model's distance from the deadline in real seconds.
        let now = match self.code_expiry {
            Some(expiry) if row.operation != Operation::Par => {
                let offset = expiry
                    .checked_sub(row.code_deadline)
                    .ok_or(ReplayError::Clock)?;
                row.now.checked_add(offset).ok_or(ReplayError::Clock)?
            }
            _ => unix_time(row.now)?,
        };
        self.clock.set(now)?;
        match row.operation {
            Operation::Par => self.redeem_par(row)?,
            Operation::Code => self.redeem_code(row)?,
            Operation::Final => {
                assert_eq!(row.input, Input::None);
                assert_eq!(row.decision, Decision::None);
            }
        }
        self.check_snapshot(row)
    }

    fn redeem_par(&mut self, row: &Observation) -> Result<(), ReplayError> {
        let mut params = url::form_urlencoded::Serializer::new(String::new());
        let client_id = match row.input {
            Input::WrongClient => "wallet-2",
            Input::Preview | Input::Allow | Input::Deny => &self.client_id,
            _ => return Err(ReplayError::Fixture),
        };
        params
            .append_pair("client_id", client_id)
            .append_pair("request_uri", REQUEST_URI);
        if row.input != Input::Preview {
            params.append_pair(AUTHORIZATION_COMPLETE_QUERY, "1");
        }
        if row.input == Input::Deny {
            params.append_pair(OIDF_USER_REJECT_QUERY, "1");
        }
        let params = parse_oauth_form(params.finish().as_bytes())?;
        let response = self.server.authorize(&params)?;
        let location = url::Url::parse(response.location()).map_err(|_| ReplayError::Response)?;
        let error = location
            .query_pairs()
            .find_map(|(name, value)| (name == "error").then_some(value));
        let code = location
            .query_pairs()
            .find_map(|(name, value)| (name == "code").then_some(value));
        let decision = match (error.as_deref(), code) {
            (Some("invalid_request_uri"), None) => Decision::Rejected,
            (Some("access_denied"), None) => Decision::Denied,
            (None, Some(code)) => {
                assert!(self
                    .code
                    .replace(Zeroizing::new(code.into_owned()))
                    .is_none());
                self.code_expiry = Some(
                    unix_time(row.now)?
                        .checked_add(AUTHORIZATION_CODE_EXPIRES_IN_SECONDS)
                        .ok_or(ReplayError::Clock)?,
                );
                Decision::IssuedCode
            }
            (None, None) if location.path() == "/authorize" => Decision::Previewed,
            _ => return Err(ReplayError::Response),
        };
        assert_eq!(decision, row.decision, "{} step {}", row.scenario, row.step);
        if decision != Decision::Previewed {
            assert_eq!(location.host_str(), Some("wallet.example"));
            assert_eq!(location.path(), "/callback");
        }
        Ok(())
    }

    fn redeem_code(&mut self, row: &Observation) -> Result<(), ReplayError> {
        let mut params = url::form_urlencoded::Serializer::new(String::new());
        params.append_pair("client_id", &self.client_id);
        match row.input {
            Input::Valid => {
                params.append_pair("code_verifier", VERIFIER);
            }
            Input::WrongVerifier => {
                params.append_pair("code_verifier", WRONG_VERIFIER);
            }
            Input::MissingVerifier => {}
            _ => return Err(ReplayError::Fixture),
        }
        let params = parse_oauth_form(params.finish().as_bytes())?;
        let code = self.code.as_ref().ok_or(ReplayError::State)?;
        let result =
            self.server
                .dispatch_authorization_code(code, &params, &self.client, |claim| {
                    self.server.issue_tokens_for_code(claim, valid_dpop)
                });
        match row.decision {
            Decision::IssuedToken => {
                let token = result?;
                assert!(self.token.replace(token).is_none());
            }
            Decision::Rejected | Decision::Failed => assert_eq!(
                result.err().map(|error| error.reason),
                Some(OAuthHttpErrorReason::InvalidGrant),
                "{} step {}",
                row.scenario,
                row.step,
            ),
            _ => return Err(ReplayError::Fixture),
        }
        Ok(())
    }

    fn check_snapshot(&self, row: &Observation) -> Result<(), ReplayError> {
        let par = self
            .server
            .par_records
            .lock()
            .map_err(|_| ReplayError::State)?;
        let record = par.get(REQUEST_URI).ok_or(ReplayError::State)?;
        assert_eq!(record.expires_at, unix_time(row.par_expiry)?);
        assert_eq!(
            u8::from(record.used),
            row.par_used,
            "{} step {}",
            row.scenario,
            row.step
        );
        drop(par);

        let snapshot = self.server.tokens.code_store_snapshot()?;
        assert_eq!(
            snapshot.code_records,
            usize::from(row.code_created),
            "{} step {}",
            row.scenario,
            row.step
        );
        let expected_expiry = if row.code_available == 1 {
            self.code_expiry
        } else {
            None
        };
        assert_eq!(
            snapshot.available_expiry, expected_expiry,
            "{} step {}",
            row.scenario, row.step
        );
        assert_eq!(
            u8::from(snapshot.available_expiry.is_some()),
            row.code_available
        );
        assert_eq!(snapshot.access_tokens, usize::from(row.token_issued));
        assert_eq!(snapshot.refresh_tokens, usize::from(row.token_issued));
        assert_eq!(u8::from(self.token.is_some()), row.token_issued);
        if let Some(token) = &self.token {
            self.server
                .lookup_access_token_security_context(&token.access_token)?;
            let refresh = token
                .refresh_token
                .as_deref()
                .ok_or(ReplayError::Response)?;
            self.server.tokens.load_refresh(refresh)?;
        }
        Ok(())
    }
}

fn unix_time(tick: u64) -> Result<u64, ReplayError> {
    REPLAY_EPOCH_UNIX
        .checked_add(tick)
        .ok_or(ReplayError::Clock)
}

struct ReplayClock(AtomicI64);

impl ReplayClock {
    fn set(&self, now: u64) -> Result<(), ReplayError> {
        let now = i64::try_from(now).map_err(|_| ReplayError::Clock)?;
        assert!(now >= self.0.swap(now, Ordering::SeqCst));
        Ok(())
    }
}

impl Clock for ReplayClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}
