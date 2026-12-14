// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use openid4vci_http::{Clock, OAuthHttpError, OAuthHttpErrorReason, OAuthHttpResult};

use super::exchange_token_tests::{
    assert_invalid_grant, code_record, publish_pair, refresh_exchange, refresh_token, valid_dpop,
};
use super::run::{ACCESS_TOKEN_EXPIRES_IN_SECONDS, REFRESH_TOKEN_EXPIRES_IN_SECONDS};
use super::store_authorization_state::{AccessTokenRecord, ExampleOAuthAuthorizationServer};
use super::store_token_families::{TokenFamilyStore, CLAIM_PUBLICATION_WINDOW_SECONDS};

const CODE: &str = "retention-test-code";
const START: u64 = 10_000;
const ACCESS_EXPIRY: u64 = START + ACCESS_TOKEN_EXPIRES_IN_SECONDS;
const REFRESH_EXPIRY: u64 = START + REFRESH_TOKEN_EXPIRES_IN_SECONDS;
const LATE_REFRESH_TIME: u64 = REFRESH_EXPIRY - 1;
const LATE_ACCESS_EXPIRY: u64 = LATE_REFRESH_TIME + ACCESS_TOKEN_EXPIRES_IN_SECONDS;
const CLAIM_DEADLINE: u64 = START + CLAIM_PUBLICATION_WINDOW_SECONDS;

#[test]
fn family_is_collected_at_the_exact_latest_expiry() -> OAuthHttpResult<()> {
    let (server, clock) = server_with_clock()?;
    let issued = publish_pair(&server, CODE)?;
    let refresh = refresh_token(&issued)?;

    clock.set(ACCESS_EXPIRY - 1)?;
    assert!(server
        .lookup_access_token_security_context(&issued.access_token)
        .is_ok());
    clock.set(ACCESS_EXPIRY)?;
    assert_expired_access(&server, &issued.access_token);

    clock.set(LATE_REFRESH_TIME)?;
    assert!(server.tokens.load_refresh(refresh).is_ok());
    server.tokens.collect_consumed_codes()?;
    assert_retained(&server);

    clock.set(REFRESH_EXPIRY)?;
    assert_invalid_grant(server.tokens.load_refresh(refresh));
    server.tokens.collect_consumed_codes()?;
    server.tokens.insert_code(CODE, code_record())?;
    assert_expired_access(&server, &issued.access_token);
    Ok(())
}

#[test]
fn late_refresh_extends_retention_even_after_replay_removes_the_tokens() -> OAuthHttpResult<()> {
    for replay in [false, true] {
        let (server, clock) = server_with_clock()?;
        let issued = publish_pair(&server, CODE)?;
        let refresh = refresh_token(&issued)?;
        clock.set(LATE_REFRESH_TIME)?;
        let refreshed = refresh_exchange(&server, refresh, valid_dpop)?;
        if replay {
            assert_invalid_grant(server.tokens.take_code(CODE));
            assert_expired_access(&server, &refreshed.access_token);
        }

        clock.set(REFRESH_EXPIRY)?;
        assert_invalid_grant(server.tokens.load_refresh(refresh));
        clock.set(LATE_ACCESS_EXPIRY - 1)?;
        assert_eq!(
            server
                .lookup_access_token_security_context(&refreshed.access_token)
                .is_ok(),
            !replay
        );
        server.tokens.collect_consumed_codes()?;
        assert_retained(&server);

        clock.set(LATE_ACCESS_EXPIRY)?;
        server.tokens.collect_consumed_codes()?;
        server.tokens.insert_code(CODE, code_record())?;
        assert_expired_access(&server, &refreshed.access_token);
    }
    Ok(())
}

#[test]
fn stalled_code_claim_stays_while_it_can_publish_and_collects_after_abandonment(
) -> OAuthHttpResult<()> {
    let (server, clock) = server_with_clock()?;
    let mut record = code_record();
    record.expires_at = START + 1;
    server.tokens.insert_code(CODE, record)?;
    let claim = server.tokens.take_code(CODE)?;

    clock.set(CLAIM_DEADLINE - 1)?;
    server.tokens.collect_consumed_codes()?;
    assert_retained(&server);

    drop(claim);
    server.tokens.collect_consumed_codes()?;
    server.tokens.insert_code(CODE, code_record())?;
    Ok(())
}

#[test]
fn code_claim_can_publish_one_second_before_its_fixed_deadline() -> OAuthHttpResult<()> {
    let (server, clock) = server_with_clock()?;
    let claim_time = START + 10;
    let mut record = code_record();
    record.expires_at = claim_time + 1;
    server.tokens.insert_code(CODE, record)?;

    clock.set(claim_time)?;
    let claim = server.tokens.take_code(CODE)?;
    clock.set(claim_time + CLAIM_PUBLICATION_WINDOW_SECONDS - 1)?;
    server.tokens.collect_consumed_codes()?;
    let issued = server.issue_tokens_for_code(&claim, valid_dpop)?;
    assert!(server
        .lookup_access_token_security_context(&issued.access_token)
        .is_ok());
    assert!(server.tokens.load_refresh(refresh_token(&issued)?).is_ok());
    Ok(())
}

#[test]
fn expired_claim_is_collected_and_cannot_publish_into_its_replacement() -> OAuthHttpResult<()> {
    let (server, clock) = server_with_clock()?;
    server.tokens.insert_code(CODE, code_record())?;
    let stale = server.tokens.take_code(CODE)?;

    clock.set(CLAIM_DEADLINE - 1)?;
    server.tokens.collect_consumed_codes()?;
    assert_retained(&server);

    clock.set(CLAIM_DEADLINE)?;
    // The deadline is enforced even when the sweep has yet to run.
    assert_invalid_grant(server.issue_tokens_for_code(&stale, valid_dpop));
    clock.set(CLAIM_DEADLINE - 1)?;
    assert_invalid_grant(server.issue_tokens_for_code(&stale, valid_dpop));
    clock.set(CLAIM_DEADLINE)?;
    server.tokens.collect_consumed_codes()?;
    assert_invalid_grant(server.issue_tokens_for_code(&stale, valid_dpop));

    // Reuse the digest while the expired handle still exists. The new
    // claim's publication window must confer no authority on that handle.
    server.tokens.insert_code(CODE, code_record())?;
    let replacement = server.tokens.take_code(CODE)?;
    assert_invalid_grant(server.issue_tokens_for_code(&stale, valid_dpop));
    let issued = server.issue_tokens_for_code(&replacement, valid_dpop)?;
    assert!(server
        .lookup_access_token_security_context(&issued.access_token)
        .is_ok());
    Ok(())
}

#[test]
fn collected_revoked_claim_cannot_publish_into_a_replacement_family() -> OAuthHttpResult<()> {
    let (server, _) = server_with_clock()?;
    server.tokens.insert_code(CODE, code_record())?;
    let stale = server.tokens.take_code(CODE)?;
    assert_invalid_grant(server.tokens.take_code(CODE));
    server.tokens.collect_consumed_codes()?;
    server.tokens.insert_code(CODE, code_record())?;
    let replacement = server.tokens.take_code(CODE)?;

    assert_invalid_grant(server.issue_tokens_for_code(&stale, valid_dpop));
    let issued = server.issue_tokens_for_code(&replacement, valid_dpop)?;
    assert!(server
        .lookup_access_token_security_context(&issued.access_token)
        .is_ok());
    Ok(())
}

#[test]
fn stalled_refresh_cannot_publish_at_expiry_with_or_without_collection() -> OAuthHttpResult<()> {
    for collect in [false, true] {
        let (server, clock) = server_with_clock()?;
        let issued = publish_pair(&server, CODE)?;
        let refresh = refresh_token(&issued)?;
        clock.set(LATE_REFRESH_TIME)?;
        assert_invalid_grant(refresh_exchange(&server, refresh, || {
            // This callback runs after the refresh lookup and before the
            // resulting access token can enter the store.
            clock.set(REFRESH_EXPIRY)?;
            if collect {
                server.tokens.collect_consumed_codes()?;
                server.tokens.insert_code(CODE, code_record())?;
            }
            valid_dpop()
        }));
        assert_invalid_grant(server.tokens.load_refresh(refresh));
        assert_expired_access(&server, &issued.access_token);
    }
    Ok(())
}

#[test]
fn stale_refresh_cannot_publish_with_reused_code_and_token_digests() -> OAuthHttpResult<()> {
    let (server, clock) = server_with_clock()?;
    let issued = publish_pair(&server, CODE)?;
    let refresh = refresh_token(&issued)?;
    let stale_grant = server.tokens.load_refresh(refresh)?;
    clock.set(REFRESH_EXPIRY)?;
    server.tokens.collect_consumed_codes()?;

    // Reuse the old digests deliberately to keep the generation check
    // independent of the randomness used by the normal token issuer.
    server.tokens.insert_code(CODE, code_record())?;
    let replacement = server.tokens.take_code(CODE)?;
    let mut replacement_refresh = stale_grant.record.clone();
    replacement_refresh.expires_at = REFRESH_EXPIRY + REFRESH_TOKEN_EXPIRES_IN_SECONDS;
    let access = || AccessTokenRecord {
        dpop_jkt: "dpop-key".to_owned(),
        attested_client_id: replacement.record.attested_client_id.clone(),
        credential_authorizations: replacement.record.credential_authorizations.clone(),
        expires_at: REFRESH_EXPIRY + ACCESS_TOKEN_EXPIRES_IN_SECONDS,
    };
    server.tokens.publish_pair(
        &replacement,
        &issued.access_token,
        access(),
        refresh,
        replacement_refresh,
    )?;
    assert_invalid_grant(server.tokens.publish_refresh(
        refresh,
        &stale_grant,
        "candidate",
        access(),
    ));
    assert!(refresh_exchange(&server, refresh, valid_dpop).is_ok());
    Ok(())
}

#[test]
fn wall_clock_rollback_cannot_restore_expired_token_validity() -> OAuthHttpResult<()> {
    let (server, clock) = server_with_clock()?;
    let issued = publish_pair(&server, CODE)?;
    let refresh = refresh_token(&issued)?;
    clock.set(REFRESH_EXPIRY)?;
    assert_invalid_grant(server.tokens.load_refresh(refresh));

    clock.set(START)?;
    assert_invalid_grant(server.tokens.load_refresh(refresh));
    assert_expired_access(&server, &issued.access_token);
    server.tokens.collect_consumed_codes()?;
    server.tokens.insert_code(CODE, code_record())?;
    Ok(())
}

fn assert_retained(server: &ExampleOAuthAuthorizationServer) {
    assert_eq!(
        server.tokens.insert_code(CODE, code_record()),
        Err(OAuthHttpError::new(OAuthHttpErrorReason::InvalidRequest))
    );
}

fn assert_expired_access(server: &ExampleOAuthAuthorizationServer, access: &str) {
    assert_eq!(
        server.lookup_access_token_security_context(access).err(),
        Some(OAuthHttpError::new(OAuthHttpErrorReason::InvalidDpopProof))
    );
}

fn server_with_clock() -> OAuthHttpResult<(ExampleOAuthAuthorizationServer, Arc<TestClock>)> {
    let clock = Arc::new(TestClock(AtomicI64::new(0)));
    clock.set(START)?;
    let mut server = ExampleOAuthAuthorizationServer::new(
        "https://issuer.example/".to_owned(),
        "https://issuer.example/".to_owned(),
    );
    server.tokens = TokenFamilyStore::new(clock.clone());
    Ok((server, clock))
}

#[derive(Default)]
pub(super) struct TestClock(AtomicI64);

impl TestClock {
    pub(super) fn set(&self, value: u64) -> OAuthHttpResult<()> {
        let value = i64::try_from(value)
            .map_err(|_| OAuthHttpError::new(OAuthHttpErrorReason::InvalidRequest))?;
        self.0.store(value, Ordering::SeqCst);
        Ok(())
    }
}

impl Clock for TestClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}
