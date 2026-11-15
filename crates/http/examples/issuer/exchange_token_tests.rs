// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Client and client-instance binding tests for token exchanges.

use std::sync::{mpsc, Barrier};
use std::time::Duration;

use openid4vci_http::{
    parse_oauth_form, AccessTokenValidator, CredentialAuthorizationDecision, OAuthHttpError,
    OAuthHttpErrorReason, OAuthHttpResult, TokenResponse,
};
use openid4vci_types::CredentialSelector;

use super::credential_authorization::CredentialAuthorization;
use super::exchange_token::{derive_s256_challenge, validate_refresh_client_binding};
use super::store_authorization_state::{
    AccessTokenRecord, AuthenticatedClient, CodeRecord, ExampleOAuthAuthorizationServer,
    RefreshTokenRecord,
};

pub(super) const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CODE: &str = "recorded-authorization-code";
const OTHER_CODE: &str = "unrelated-authorization-code";
const DPOP_KEY: &str = "dpop-key";
const RACE_TIMEOUT: Duration = Duration::from_secs(5);

#[test]
fn token_exchange_derives_the_rfc_7636_s256_challenge() {
    let result = derive_s256_challenge(VERIFIER);
    assert!(result.is_ok_and(|challenge| {
        challenge.code_challenge == CHALLENGE
            && challenge.code_challenge_method == reallyme_openid_oauth::CodeChallengeMethod::S256
    }));
    for invalid in ["", "short", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX!"] {
        assert_eq!(
            derive_s256_challenge(invalid)
                .err()
                .map(|error| error.reason),
            Some(OAuthHttpErrorReason::InvalidGrant)
        );
    }
}

#[test]
fn concurrent_code_exchanges_reach_issuance_at_most_once() -> OAuthHttpResult<()> {
    let server = authorization_server();
    insert_code(&server)?;
    let parameters =
        parse_oauth_form(format!("client_id=wallet-1&code_verifier={VERIFIER}").as_bytes())?;
    let client = client();
    let barrier = Barrier::new(2);
    let try_exchange = || {
        barrier.wait();
        server.dispatch_authorization_code(CODE, &parameters, &client, |_| Ok(()))
    };
    let (left, right) = std::thread::scope(|scope| {
        let first = scope.spawn(try_exchange);
        let second = try_exchange();
        (first.join(), second)
    });
    let left = left.map_err(|_| OAuthHttpError::new(OAuthHttpErrorReason::InvalidRequest))?;
    let rejected = Err(OAuthHttpError::new(OAuthHttpErrorReason::InvalidGrant));
    assert!(matches!((left, right), (Ok(()), err) | (err, Ok(())) if err == rejected));
    Ok(())
}

#[test]
fn wrong_pkce_or_client_blocks_the_composed_issuance_gate() -> OAuthHttpResult<()> {
    for (id, verifier) in [("wallet-2", VERIFIER), ("wallet-1", CHALLENGE)] {
        let server = authorization_server();
        insert_code(&server)?;
        let parameters =
            parse_oauth_form(format!("client_id={id}&code_verifier={verifier}").as_bytes())?;
        let result = server.dispatch_authorization_code(CODE, &parameters, &client(), |_| Ok(()));
        assert_eq!(
            result,
            Err(OAuthHttpError::new(OAuthHttpErrorReason::InvalidGrant))
        );
    }
    Ok(())
}

fn insert_code(server: &ExampleOAuthAuthorizationServer) -> OAuthHttpResult<()> {
    server.tokens.insert_code(CODE, code_record())
}

#[test]
fn authorization_code_binding_accepts_the_original_client_instance() -> OAuthHttpResult<()> {
    let server = authorization_server();
    insert_code(&server)?;
    let parameters =
        parse_oauth_form(format!("client_id=wallet-1&code_verifier={VERIFIER}").as_bytes())?;
    server.dispatch_authorization_code(CODE, &parameters, &client(), |_| Ok(()))
}

#[test]
fn authorization_code_binding_rejects_a_different_client_instance() -> OAuthHttpResult<()> {
    let server = authorization_server();
    insert_code(&server)?;
    let parameters =
        parse_oauth_form(format!("client_id=wallet-1&code_verifier={VERIFIER}").as_bytes())?;
    let different = AuthenticatedClient {
        subject: "wallet-subject".to_owned(),
        instance_key_thumbprint: "different-instance-key".to_owned(),
    };
    assert_eq!(
        server.dispatch_authorization_code(CODE, &parameters, &different, |_| Ok(())),
        Err(OAuthHttpError::new(OAuthHttpErrorReason::InvalidGrant))
    );
    Ok(())
}

#[test]
fn refresh_binding_rejects_a_different_client_identifier() {
    let parameters = parse_oauth_form(b"client_id=wallet-2");
    assert_eq!(
        parameters.as_ref().ok().and_then(|parameters| {
            validate_refresh_client_binding(parameters, &client(), &refresh_record())
                .err()
                .map(|error| error.reason)
        }),
        Some(OAuthHttpErrorReason::InvalidGrant)
    );
}

#[test]
fn access_token_authorizes_its_configuration_and_credential_identifier() {
    let server = authorization_server();
    let token = publish_pair(&server, CODE);

    assert!(token.as_ref().is_ok_and(|token| {
        matches!(
            server.authorize_access_token_credential(
                &token.access_token,
                &CredentialSelector::ConfigurationId("pid".to_owned()),
            ),
            Ok(CredentialAuthorizationDecision::Authorized(_))
        ) && matches!(
            server.authorize_access_token_credential(
                &token.access_token,
                &CredentialSelector::CredentialIdentifier("pid-credential-1".to_owned()),
            ),
            Ok(CredentialAuthorizationDecision::Authorized(_))
        )
    }));
}

#[test]
fn access_token_rejects_cross_configuration_substitution() {
    let server = authorization_server();
    let token = publish_pair(&server, CODE);
    let decision = token.as_ref().ok().and_then(|token| {
        server
            .authorize_access_token_credential(
                &token.access_token,
                &CredentialSelector::ConfigurationId("pid-mdoc".to_owned()),
            )
            .ok()
    });

    assert!(matches!(
        decision,
        Some(CredentialAuthorizationDecision::InsufficientAuthorization)
    ));
}

#[test]
fn access_token_without_credential_authorization_fails_closed() -> OAuthHttpResult<()> {
    let server = authorization_server();
    let mut record = code_record();
    record.credential_authorizations.clear();
    server.tokens.insert_code(CODE, record)?;
    let token = exchange_code(&server, CODE, valid_dpop)?;
    assert!(matches!(
        server
            .authorize_access_token_credential(
                &token.access_token,
                &CredentialSelector::ConfigurationId("pid".to_owned()),
            )
            .ok(),
        Some(CredentialAuthorizationDecision::InsufficientAuthorization)
    ));
    Ok(())
}

#[test]
fn access_token_distinguishes_unknown_selector_kinds() {
    let server = authorization_server();
    let token = publish_pair(&server, CODE);

    assert!(token.as_ref().is_ok_and(|token| {
        matches!(
            server.authorize_access_token_credential(
                &token.access_token,
                &CredentialSelector::ConfigurationId("unknown".to_owned()),
            ),
            Ok(CredentialAuthorizationDecision::UnknownCredentialConfiguration)
        ) && matches!(
            server.authorize_access_token_credential(
                &token.access_token,
                &CredentialSelector::CredentialIdentifier("unknown".to_owned()),
            ),
            Ok(CredentialAuthorizationDecision::UnknownCredentialIdentifier)
        )
    }));
}

#[test]
fn refreshed_access_token_preserves_original_credential_authorization() -> OAuthHttpResult<()> {
    let server = authorization_server();
    let issued = publish_pair(&server, CODE)?;
    let refresh = refresh_token(&issued)?;
    let token = refresh_exchange(&server, refresh, valid_dpop)?;

    assert!(matches!(
        server.authorize_access_token_credential(
            &token.access_token,
            &CredentialSelector::ConfigurationId("pid".to_owned()),
        ),
        Ok(CredentialAuthorizationDecision::Authorized(_))
    ));
    assert!(token.refresh_token.as_deref() == Some(refresh));
    Ok(())
}

#[test]
fn replay_before_publication_prevents_the_original_exchange_from_publishing() -> OAuthHttpResult<()>
{
    let server = authorization_server();
    insert_code(&server)?;
    replay_while_verifying_dpop(&server, |verify| exchange_code(&server, CODE, verify))?;
    assert_invalid_grant(exchange_code(&server, CODE, valid_dpop));
    Ok(())
}

#[test]
fn replay_after_publication_revokes_all_tokens_for_only_that_code() -> OAuthHttpResult<()> {
    let server = authorization_server();
    let original = publish_pair(&server, CODE)?;
    let refresh = refresh_token(&original)?;
    let refreshed = refresh_exchange(&server, refresh, valid_dpop)?;
    let unrelated = publish_pair(&server, OTHER_CODE)?;
    assert_invalid_grant(exchange_code(&server, "unknown-code", valid_dpop));
    assert!(server.validate_access_token(&original.access_token).is_ok());
    assert!(server
        .validate_access_token(&refreshed.access_token)
        .is_ok());

    for _ in 0..2 {
        assert_invalid_grant(exchange_code(&server, CODE, valid_dpop));
        assert_access_revoked(&server, &original.access_token);
        assert_access_revoked(&server, &refreshed.access_token);
        assert_invalid_grant(refresh_exchange(&server, refresh, valid_dpop));
    }

    assert!(server
        .validate_access_token(&unrelated.access_token)
        .is_ok());
    let unrelated_refreshed = refresh_exchange(&server, refresh_token(&unrelated)?, valid_dpop)?;
    assert!(server
        .validate_access_token(&unrelated_refreshed.access_token)
        .is_ok());
    Ok(())
}

#[test]
fn replay_during_refresh_prevents_publication_of_the_refreshed_access_token() -> OAuthHttpResult<()>
{
    let server = authorization_server();
    let original = publish_pair(&server, CODE)?;
    let refresh = refresh_token(&original)?;
    replay_while_verifying_dpop(&server, |verify| refresh_exchange(&server, refresh, verify))?;
    assert_access_revoked(&server, &original.access_token);
    assert_invalid_grant(refresh_exchange(&server, refresh, valid_dpop));
    Ok(())
}

#[test]
fn rejected_pair_publication_leaves_its_access_token_inactive() -> OAuthHttpResult<()> {
    let server = authorization_server();
    let original = publish_pair(&server, CODE)?;
    let refresh = refresh_token(&original)?;
    server.tokens.insert_code(OTHER_CODE, code_record())?;
    let other = server.tokens.take_code(OTHER_CODE)?;
    let candidate = "unpublished-access-token";
    let access = AccessTokenRecord {
        dpop_jkt: DPOP_KEY.to_owned(),
        client_subject: client().subject.clone(),
        credential_authorizations: vec![CredentialAuthorization::SdJwtPid],
        expires_at: u64::MAX,
    };
    assert_eq!(
        server
            .tokens
            .publish_pair(&other, candidate, access, refresh, refresh_record()),
        Err(thread_error(()))
    );
    assert_access_revoked(&server, candidate);
    assert!(server.validate_access_token(&original.access_token).is_ok());
    assert!(refresh_exchange(&server, refresh, valid_dpop).is_ok());
    Ok(())
}

fn replay_while_verifying_dpop(
    server: &ExampleOAuthAuthorizationServer,
    exchange: impl FnOnce(&dyn Fn() -> OAuthHttpResult<String>) -> OAuthHttpResult<TokenResponse> + Send,
) -> OAuthHttpResult<()> {
    let (reached_proof, proof_started) = mpsc::channel();
    let (resume_exchange, resume) = mpsc::channel();
    std::thread::scope(|scope| {
        let pending = scope.spawn(move || {
            exchange(&|| {
                reached_proof.send(()).map_err(thread_error)?;
                resume.recv_timeout(RACE_TIMEOUT).map_err(thread_error)?;
                valid_dpop()
            })
        });
        // The exchange has already taken the code or loaded the refresh
        // grant. Complete replay before letting it try to publish tokens.
        proof_started
            .recv_timeout(RACE_TIMEOUT)
            .map_err(thread_error)?;
        let replay = exchange_code(server, CODE, valid_dpop);
        resume_exchange.send(()).map_err(thread_error)?;
        assert_invalid_grant(replay);
        assert_invalid_grant(pending.join().map_err(thread_error)?);
        Ok(())
    })
}

pub(super) fn publish_pair(
    server: &ExampleOAuthAuthorizationServer,
    code: &str,
) -> OAuthHttpResult<TokenResponse> {
    server.tokens.insert_code(code, code_record())?;
    exchange_code(server, code, valid_dpop)
}

fn exchange_code(
    server: &ExampleOAuthAuthorizationServer,
    code: &str,
    verify_dpop: impl FnOnce() -> OAuthHttpResult<String>,
) -> OAuthHttpResult<TokenResponse> {
    let parameters =
        parse_oauth_form(format!("client_id=wallet-1&code_verifier={VERIFIER}").as_bytes())?;
    server.dispatch_authorization_code(code, &parameters, &client(), |claim| {
        server.issue_tokens_for_code(claim, verify_dpop)
    })
}

pub(super) fn refresh_exchange(
    server: &ExampleOAuthAuthorizationServer,
    refresh: &str,
    verify_dpop: impl FnOnce() -> OAuthHttpResult<String>,
) -> OAuthHttpResult<TokenResponse> {
    let parameters =
        parse_oauth_form(format!("client_id=wallet-1&refresh_token={refresh}").as_bytes())?;
    server.dispatch_refresh_exchange(&parameters, &client(), verify_dpop)
}

pub(super) fn refresh_token(response: &TokenResponse) -> OAuthHttpResult<&str> {
    response
        .refresh_token
        .as_deref()
        .ok_or_else(|| thread_error(()))
}

pub(super) fn valid_dpop() -> OAuthHttpResult<String> {
    Ok(DPOP_KEY.to_owned())
}

pub(super) fn assert_invalid_grant<T>(result: OAuthHttpResult<T>) {
    assert_eq!(
        result.err().map(|error| error.reason),
        Some(OAuthHttpErrorReason::InvalidGrant)
    );
}

fn assert_access_revoked(server: &ExampleOAuthAuthorizationServer, token: &str) {
    let rejected = Some(OAuthHttpErrorReason::InvalidDpopProof);
    assert_eq!(
        server
            .validate_access_token(token)
            .err()
            .map(|error| error.reason),
        rejected
    );
    assert_eq!(
        server
            .authorize_credential_request(
                token,
                &CredentialSelector::ConfigurationId("pid".to_owned())
            )
            .err()
            .map(|error| error.reason),
        rejected
    );
    assert_eq!(
        server
            .authorize_deferred_credential_request(token, "transaction-1")
            .err()
            .map(|error| error.reason),
        rejected
    );
    assert_eq!(
        server
            .authorize_notification_request(token, "notification-1")
            .err()
            .map(|error| error.reason),
        rejected
    );
}

fn thread_error<T>(_: T) -> OAuthHttpError {
    OAuthHttpError::new(OAuthHttpErrorReason::InvalidRequest)
}

fn client() -> AuthenticatedClient {
    AuthenticatedClient {
        subject: "wallet-subject".to_owned(),
        instance_key_thumbprint: "instance-key-1".to_owned(),
    }
}

pub(super) fn code_record() -> CodeRecord {
    CodeRecord {
        client_id: "wallet-1".to_owned(),
        client_subject: "wallet-subject".to_owned(),
        client_instance_key_thumbprint: "instance-key-1".to_owned(),
        code_challenge: CHALLENGE.to_owned(),
        dpop_jkt: Some(DPOP_KEY.to_owned()),
        credential_authorizations: vec![CredentialAuthorization::SdJwtPid],
        expires_at: u64::MAX,
    }
}

fn refresh_record() -> RefreshTokenRecord {
    RefreshTokenRecord {
        client_id: "wallet-1".to_owned(),
        client_subject: "wallet-subject".to_owned(),
        client_instance_key_thumbprint: "instance-key-1".to_owned(),
        credential_authorizations: vec![CredentialAuthorization::SdJwtPid],
        expires_at: u64::MAX,
    }
}

fn authorization_server() -> ExampleOAuthAuthorizationServer {
    ExampleOAuthAuthorizationServer::new(
        "https://issuer.example/".to_owned(),
        "https://issuer.example/".to_owned(),
    )
}
