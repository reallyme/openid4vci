// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Client and client-instance binding tests for token exchanges.

use std::sync::Barrier;

use openid4vci_http::{
    parse_oauth_form, CredentialAuthorizationDecision, OAuthHttpError, OAuthHttpErrorReason,
    OAuthHttpResult,
};
use openid4vci_types::CredentialSelector;

use super::credential_authorization::CredentialAuthorization;
use super::exchange_token::{derive_s256_challenge, validate_refresh_client_binding};
use super::store_authorization_state::{
    opaque_token_digest, AccessTokenRecord, AuthenticatedClient, CodeRecord,
    ExampleOAuthAuthorizationServer, RefreshTokenRecord,
};

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CODE: &str = "recorded-authorization-code";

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
    let server = authorization_server();
    for (id, verifier) in [("wallet-2", VERIFIER), ("wallet-1", CHALLENGE)] {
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
    let mut record = code_record();
    record.code_challenge = CHALLENGE.to_owned();
    server
        .code_records
        .lock()
        .map_err(|_| OAuthHttpError::new(OAuthHttpErrorReason::InvalidRequest))?
        .insert(opaque_token_digest(CODE), record);
    Ok(())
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
    let token = server.issue_access_token(
        "dpop-key".to_owned(),
        "wallet-subject".to_owned(),
        vec![CredentialAuthorization::SdJwtPid],
    );

    assert!(token.as_ref().is_ok_and(|token| {
        matches!(
            server.authorize_access_token_credential(
                token,
                &CredentialSelector::ConfigurationId("pid".to_owned()),
            ),
            Ok(CredentialAuthorizationDecision::Authorized(_))
        ) && matches!(
            server.authorize_access_token_credential(
                token,
                &CredentialSelector::CredentialIdentifier("pid-credential-1".to_owned()),
            ),
            Ok(CredentialAuthorizationDecision::Authorized(_))
        )
    }));
}

#[test]
fn access_token_rejects_cross_configuration_substitution() {
    let server = authorization_server();
    let token = server.issue_access_token(
        "dpop-key".to_owned(),
        "wallet-subject".to_owned(),
        vec![CredentialAuthorization::SdJwtPid],
    );
    let decision = token.as_ref().ok().and_then(|token| {
        server
            .authorize_access_token_credential(
                token,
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
fn access_token_without_credential_authorization_fails_closed() {
    let server = authorization_server();
    let token = "access-token-without-authorization".to_owned();
    let record = AccessTokenRecord {
        dpop_jkt: "dpop-key".to_owned(),
        client_subject: "wallet-subject".to_owned(),
        credential_authorizations: Vec::new(),
        expires_at: u64::MAX,
    };
    let inserted = server
        .access_tokens
        .lock()
        .map(|mut records| records.insert(opaque_token_digest(&token), record));
    assert!(inserted.is_ok());
    assert!(matches!(
        server
            .authorize_access_token_credential(
                &token,
                &CredentialSelector::ConfigurationId("pid".to_owned()),
            )
            .ok(),
        Some(CredentialAuthorizationDecision::InsufficientAuthorization)
    ));
}

#[test]
fn access_token_distinguishes_unknown_selector_kinds() {
    let server = authorization_server();
    let token = server.issue_access_token(
        "dpop-key".to_owned(),
        "wallet-subject".to_owned(),
        vec![CredentialAuthorization::SdJwtPid],
    );

    assert!(token.as_ref().is_ok_and(|token| {
        matches!(
            server.authorize_access_token_credential(
                token,
                &CredentialSelector::ConfigurationId("unknown".to_owned()),
            ),
            Ok(CredentialAuthorizationDecision::UnknownCredentialConfiguration)
        ) && matches!(
            server.authorize_access_token_credential(
                token,
                &CredentialSelector::CredentialIdentifier("unknown".to_owned()),
            ),
            Ok(CredentialAuthorizationDecision::UnknownCredentialIdentifier)
        )
    }));
}

#[test]
fn refreshed_access_token_preserves_original_credential_authorization() {
    let server = authorization_server();
    let refresh = refresh_record();
    let token = server.issue_access_token(
        "refreshed-dpop-key".to_owned(),
        refresh.client_subject.clone(),
        refresh.credential_authorizations.clone(),
    );

    assert!(token.as_ref().is_ok_and(|token| {
        matches!(
            server.authorize_access_token_credential(
                token,
                &CredentialSelector::ConfigurationId("pid".to_owned()),
            ),
            Ok(CredentialAuthorizationDecision::Authorized(_))
        )
    }));
}

fn client() -> AuthenticatedClient {
    AuthenticatedClient {
        subject: "wallet-subject".to_owned(),
        instance_key_thumbprint: "instance-key-1".to_owned(),
    }
}

fn code_record() -> CodeRecord {
    CodeRecord {
        client_id: "wallet-1".to_owned(),
        client_subject: "wallet-subject".to_owned(),
        client_instance_key_thumbprint: "instance-key-1".to_owned(),
        code_challenge: "challenge".to_owned(),
        dpop_jkt: Some("dpop-key".to_owned()),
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
