// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Credential route admission with independently validated attestation and PoP.

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use openid4vci_http::issuer_router;
use openid4vci_types::ProblemDetails;
use reallyme_openid_oauth::{OAUTH_CLIENT_ATTESTATION_HEADER, OAUTH_CLIENT_ATTESTATION_POP_HEADER};
use tower::ServiceExt;

use super::exercise_axum_issuer::{
    response_body, secured_state, security_headers_with_attestation, RouteTestError, ISSUER,
};

#[tokio::test]
async fn rejects_attestation_pop_for_a_different_audience() -> Result<(), RouteTestError> {
    assert_credential_route_rejects_attestation("https://other.example", 1_700_000_300).await
}

#[tokio::test]
async fn rejects_an_expired_attestation_despite_a_current_pop() -> Result<(), RouteTestError> {
    assert_credential_route_rejects_attestation(ISSUER, 1_699_999_999).await
}

async fn assert_credential_route_rejects_attestation(
    audience: &str,
    expiry: i64,
) -> Result<(), RouteTestError> {
    let headers =
        security_headers_with_attestation("https://issuer.example/credential", audience, expiry)?;
    let response = issuer_router(secured_state()?)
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
                .body(Body::from(
                    r#"{"credential_configuration_id":"pid","proofs":{"jwt":["a.b.c"]}}"#,
                ))
                .map_err(|_| RouteTestError::Request)?,
        )
        .await
        .map_err(|_| RouteTestError::Response)?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let problem = serde_json::from_str::<ProblemDetails>(&response_body(response).await?)
        .map_err(|_| RouteTestError::Json)?;
    assert_eq!(problem.error.as_deref(), Some("invalid_proof"));
    Ok(())
}
