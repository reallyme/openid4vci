// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! OAuth discovery, PAR, authorization and token route regressions.

use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, LOCATION};
use axum::http::{Request, StatusCode};
use openid4vci_http::issuer_router;
use reallyme_openid_oauth::{AuthorizationServerMetadata, OAUTH_CLIENT_ATTESTATION_HEADER};
use serde_json::Value;
use tower::ServiceExt;

use super::exercise_axum_issuer::{
    response_body, state_with_authorization_server_metadata,
    state_with_authorization_server_routes, RouteTestError,
};

#[tokio::test]
async fn authorization_server_discovery_publishes_the_same_document_at_both_routes(
) -> Result<(), RouteTestError> {
    let router = issuer_router(state_with_authorization_server_metadata()?);
    let mut bodies = Vec::new();
    for route in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
    ] {
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(route)
                    .body(Body::empty())
                    .map_err(|_| RouteTestError::Request)?,
            )
            .await
            .map_err(|_| RouteTestError::Response)?;
        assert_eq!(response.status(), StatusCode::OK);

        let body = response_body(response).await?;
        let metadata =
            AuthorizationServerMetadata::parse_json(&body).map_err(|_| RouteTestError::Json)?;
        assert_eq!(metadata.to_json().map_err(|_| RouteTestError::Json)?, body);
        bodies.push(body);
    }
    assert_eq!(bodies.first(), bodies.last());
    Ok(())
}

#[tokio::test]
async fn authorize_route_consumes_request_uri_returned_by_par() -> Result<(), RouteTestError> {
    let router = issuer_router(state_with_authorization_server_routes()?);
    let par = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/par")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("dpop", "dpop-proof")
                .header(OAUTH_CLIENT_ATTESTATION_HEADER, "attestation")
                .body(Body::from(
                    "client_id=client-1&redirect_uri=https%3A%2F%2Fwallet.example%2Fcb&response_type=code&code_challenge_method=S256&code_challenge=challenge",
                ))
                .map_err(|_| RouteTestError::Request)?,
        )
        .await
        .map_err(|_| RouteTestError::Response)?;
    assert_eq!(par.status(), StatusCode::CREATED);
    let body = response_body(par).await?;
    let par: Value = serde_json::from_str(&body).map_err(|_| RouteTestError::Json)?;
    let request_uri = par
        .get("request_uri")
        .and_then(Value::as_str)
        .ok_or(RouteTestError::Json)?;
    let mut authorize =
        url::Url::parse("https://issuer.example/authorize").map_err(|_| RouteTestError::Request)?;
    authorize
        .query_pairs_mut()
        .append_pair("request_uri", request_uri);
    let response = router
        .oneshot(
            Request::builder()
                .uri(authorize.as_str())
                .body(Body::empty())
                .map_err(|_| RouteTestError::Request)?,
        )
        .await
        .map_err(|_| RouteTestError::Response)?;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some("https://wallet.example/cb?code=test-code&iss=https%3A%2F%2Fissuer.example")
    );
    Ok(())
}

#[tokio::test]
async fn authorize_route_rejects_ambiguous_request_uri_parameter() -> Result<(), RouteTestError> {
    let response = issuer_router(state_with_authorization_server_routes()?)
        .oneshot(
            Request::builder()
                .uri("/authorize?request_uri=urn%3Aopenid4vci%3Atest-request&request_uri=ignored")
                .body(Body::empty())
                .map_err(|_| RouteTestError::Request)?,
        )
        .await
        .map_err(|_| RouteTestError::Response)?;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(!response.headers().contains_key(LOCATION));
    let body = response_body(response).await?;
    let error: Value = serde_json::from_str(&body).map_err(|_| RouteTestError::Json)?;
    assert_eq!(
        error.get("error").and_then(Value::as_str),
        Some("invalid_request")
    );
    Ok(())
}

#[tokio::test]
async fn token_route_rejects_repeated_grant_parameters() -> Result<(), RouteTestError> {
    let response = issuer_router(state_with_authorization_server_routes()?)
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/token")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("dpop", "dpop-proof")
                .header(OAUTH_CLIENT_ATTESTATION_HEADER, "attestation")
                .body(Body::from(
                    "grant_type=authorization_code&code=test-code&code=duplicate&code_verifier=verifier",
                ))
                .map_err(|_| RouteTestError::Request)?,
        )
        .await
        .map_err(|_| RouteTestError::Response)?;

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = response_body(response).await?;
    let error: Value = serde_json::from_str(&body).map_err(|_| RouteTestError::Json)?;
    assert_eq!(
        error.get("error").and_then(Value::as_str),
        Some("invalid_request")
    );
    assert!(error.get("access_token").is_none());
    Ok(())
}
