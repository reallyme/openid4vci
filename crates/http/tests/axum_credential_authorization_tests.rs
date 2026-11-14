// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protected Credential Endpoint access-token authorization tests.

#![cfg(feature = "axum")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{Request, StatusCode};
use axum::response::Response;
use openid4vci_http::{
    default_max_body_bytes, issuer_router, AccessTokenValidator, AxumIssuerState,
    CredentialAuthorizationDecision, DpopHttpConfig, OAuthHttpResult, ValidatedAccessToken,
};
use openid4vci_issuer::{
    CredentialIssuer, IssuanceAuthorization, IssuanceOutcome, IssuerResult, VerifiedProofSet,
};
use openid4vci_types::{CredentialRequest, CredentialSelector};
use reallyme_openid_oauth::{OAUTH_CLIENT_ATTESTATION_HEADER, OAUTH_CLIENT_ATTESTATION_POP_HEADER};
use tower::ServiceExt;

#[path = "support/exercise_axum_issuer.rs"]
mod exercise_axum_issuer;

use exercise_axum_issuer::{
    parts, response_body, secured_state_with_resource_authorization, security_headers,
    RouteTestError, TestCredentialIssuer, TestOauthVerifier, TestResourceAuthorization,
};

const CREDENTIAL_URI: &str = "https://issuer.example/credential";
const CREDENTIAL_BODY: &str = r#"{"credential_configuration_id":"pid","proofs":{"jwt":["a.b.c"]}}"#;

#[derive(Default)]
struct ObservedIssuer(AtomicUsize);

impl CredentialIssuer for ObservedIssuer {
    fn issue(
        &self,
        authorization: &IssuanceAuthorization,
        request: &CredentialRequest,
        selector: &CredentialSelector,
        proofs: Option<&VerifiedProofSet>,
    ) -> IssuerResult<IssuanceOutcome> {
        self.0.fetch_add(1, Ordering::Relaxed);
        TestCredentialIssuer.issue(authorization, request, selector, proofs)
    }
}

struct DenyingSelectorValidator {
    validate: Arc<dyn AccessTokenValidator>,
    authorization_calls: Arc<AtomicUsize>,
}

impl AccessTokenValidator for DenyingSelectorValidator {
    fn validate_access_token(&self, access_token: &str) -> OAuthHttpResult<ValidatedAccessToken> {
        self.validate.validate_access_token(access_token)
    }

    fn authorize_credential_request(
        &self,
        _access_token: &str,
        _selector: &CredentialSelector,
    ) -> OAuthHttpResult<CredentialAuthorizationDecision> {
        self.authorization_calls.fetch_add(1, Ordering::Relaxed);
        Ok(CredentialAuthorizationDecision::InsufficientAuthorization)
    }
}

#[tokio::test]
async fn rejected_bearer_token_skips_selector_authorization_and_issuance(
) -> Result<(), RouteTestError> {
    let mut config = parts()?;
    let issuer = Arc::new(ObservedIssuer::default());
    let authorization_calls = Arc::new(AtomicUsize::new(0));
    config.credential_issuer = issuer.clone();
    config.access_token_validator = Arc::new(DenyingSelectorValidator {
        validate: config.access_token_validator,
        authorization_calls: authorization_calls.clone(),
    });
    let state = AxumIssuerState::new(config).map_err(|_| RouteTestError::State)?;
    let response = issuer_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/credential")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, "Bearer invalid-token")
                .body(Body::from(CREDENTIAL_BODY))
                .map_err(|_| RouteTestError::Request)?,
        )
        .await
        .map_err(|_| RouteTestError::Response)?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response
            .headers()
            .get(WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok()),
        Some("Bearer error=\"invalid_token\"")
    );
    assert_eq!(authorization_calls.load(Ordering::Relaxed), 0);
    assert_eq!(issuer.0.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn rejected_dpop_proof_skips_selector_authorization_and_issuance(
) -> Result<(), RouteTestError> {
    let mut config = parts()?;
    let issuer = Arc::new(ObservedIssuer::default());
    let authorization_calls = Arc::new(AtomicUsize::new(0));
    config.credential_issuer = issuer.clone();
    config.access_token_validator = Arc::new(DenyingSelectorValidator {
        validate: exercise_axum_issuer::dpop_token_validator(),
        authorization_calls: authorization_calls.clone(),
    });
    config.http_security.dpop = Some(DpopHttpConfig {
        nonce: None,
        max_age_seconds: 10,
        max_future_skew_seconds: 10,
    });
    config.dpop_verifier = Some(Arc::new(TestOauthVerifier));
    let state = AxumIssuerState::new(config).map_err(|_| RouteTestError::State)?;
    let headers = security_headers("https://issuer.example/deferred_credential")?;
    let response = issuer_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/credential")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, headers.authorization)
                .header("dpop", headers.dpop)
                .body(Body::from(CREDENTIAL_BODY))
                .map_err(|_| RouteTestError::Request)?,
        )
        .await
        .map_err(|_| RouteTestError::Response)?;
    assert_credential_error(response, "invalid_proof").await?;
    assert_eq!(authorization_calls.load(Ordering::Relaxed), 0);
    assert_eq!(issuer.0.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn denied_selector_skips_issuance_after_token_validation() -> Result<(), RouteTestError> {
    let mut config = parts()?;
    let issuer = Arc::new(ObservedIssuer::default());
    let authorization_calls = Arc::new(AtomicUsize::new(0));
    config.credential_issuer = issuer.clone();
    config.access_token_validator = Arc::new(DenyingSelectorValidator {
        validate: config.access_token_validator,
        authorization_calls: authorization_calls.clone(),
    });
    let state = AxumIssuerState::new(config).map_err(|_| RouteTestError::State)?;
    let response = issuer_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/credential")
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, "Bearer access-token")
                .body(Body::from(CREDENTIAL_BODY))
                .map_err(|_| RouteTestError::Request)?,
        )
        .await
        .map_err(|_| RouteTestError::Response)?;
    assert_credential_denied(response).await?;
    assert_eq!(authorization_calls.load(Ordering::Relaxed), 1);
    assert_eq!(issuer.0.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn authorized_configuration_reaches_canonical_issuer() -> Result<(), RouteTestError> {
    let response = credential_request(
        secured_state_with_resource_authorization(TestResourceAuthorization::SdJwtPid)?,
        br#"{"credential_configuration_id":"pid","proofs":{"jwt":["a.b.c"]}}"#.to_vec(),
    )
    .await?;

    assert_eq!(response.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn cross_configuration_substitution_is_denied_before_issuance() -> Result<(), RouteTestError>
{
    let response = credential_request(
        secured_state_with_resource_authorization(TestResourceAuthorization::SdJwtPid)?,
        br#"{"credential_configuration_id":"pid-mdoc","proofs":{"jwt":["a.b.c"]}}"#.to_vec(),
    )
    .await?;

    assert_credential_denied(response).await
}

#[tokio::test]
async fn missing_credential_authorization_is_denied_before_issuance() -> Result<(), RouteTestError>
{
    let response = credential_request(
        secured_state_with_resource_authorization(TestResourceAuthorization::None)?,
        br#"{"credential_configuration_id":"pid","proofs":{"jwt":["a.b.c"]}}"#.to_vec(),
    )
    .await?;

    assert_credential_denied(response).await
}

#[tokio::test]
async fn unknown_configuration_uses_credential_endpoint_error() -> Result<(), RouteTestError> {
    let response = credential_request(
        secured_state_with_resource_authorization(TestResourceAuthorization::SdJwtPid)?,
        br#"{"credential_configuration_id":"unknown","proofs":{"jwt":["a.b.c"]}}"#.to_vec(),
    )
    .await?;

    assert_credential_error(response, "unknown_credential_configuration").await
}

#[tokio::test]
async fn unknown_identifier_uses_credential_endpoint_error() -> Result<(), RouteTestError> {
    let response = credential_request(
        secured_state_with_resource_authorization(TestResourceAuthorization::SdJwtPid)?,
        br#"{"credential_identifier":"unknown","proofs":{"jwt":["a.b.c"]}}"#.to_vec(),
    )
    .await?;

    assert_credential_error(response, "unknown_credential_identifier").await
}

#[tokio::test]
async fn malformed_selector_fails_before_resource_authorization() -> Result<(), RouteTestError> {
    let response = credential_request(
        secured_state_with_resource_authorization(TestResourceAuthorization::SdJwtPid)?,
        br#"{"credential_configuration_id":"pid","credential_identifier":"pid-credential-1","proofs":{"jwt":["a.b.c"]}}"#.to_vec(),
    )
    .await?;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = response_body(response).await?;
    let error: serde_json::Value = serde_json::from_str(&body).map_err(|_| RouteTestError::Json)?;
    assert_eq!(
        error.get("error").and_then(serde_json::Value::as_str),
        Some("invalid_credential_request")
    );
    Ok(())
}

#[tokio::test]
async fn oversized_request_fails_before_resource_authorization() -> Result<(), RouteTestError> {
    let oversized_length = default_max_body_bytes()
        .checked_add(1)
        .ok_or(RouteTestError::Request)?;
    let response = credential_request(
        secured_state_with_resource_authorization(TestResourceAuthorization::SdJwtPid)?,
        vec![b'a'; oversized_length],
    )
    .await?;

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    Ok(())
}

async fn credential_request(
    state: AxumIssuerState,
    body: Vec<u8>,
) -> Result<Response, RouteTestError> {
    let headers = security_headers(CREDENTIAL_URI)?;
    issuer_router(state)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/credential")
                .header(CONTENT_TYPE, "application/json")
                .header("dpop", headers.dpop)
                .header(AUTHORIZATION, headers.authorization)
                .header(OAUTH_CLIENT_ATTESTATION_HEADER, headers.client_attestation)
                .header(
                    OAUTH_CLIENT_ATTESTATION_POP_HEADER,
                    headers.client_attestation_pop,
                )
                .body(Body::from(body))
                .map_err(|_| RouteTestError::Request)?,
        )
        .await
        .map_err(|_| RouteTestError::Response)
}

async fn assert_credential_denied(response: Response) -> Result<(), RouteTestError> {
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = response_body(response).await?;
    let error: serde_json::Value = serde_json::from_str(&body).map_err(|_| RouteTestError::Json)?;
    assert_eq!(
        error.get("error").and_then(serde_json::Value::as_str),
        Some("insufficient_scope")
    );
    Ok(())
}

async fn assert_credential_error(
    response: Response,
    expected_error: &str,
) -> Result<(), RouteTestError> {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = response_body(response).await?;
    let error: serde_json::Value = serde_json::from_str(&body).map_err(|_| RouteTestError::Json)?;
    assert_eq!(
        error.get("error").and_then(serde_json::Value::as_str),
        Some(expected_error)
    );
    Ok(())
}
