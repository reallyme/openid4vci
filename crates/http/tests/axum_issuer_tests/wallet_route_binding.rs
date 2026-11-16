// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Composes the wallet's request builders with the issuer HTTP adapter.

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use axum::Router;
use openid4vci_http::{issuer_router, AxumIssuerState};
use openid4vci_types::Proofs;
use reallyme_openid4vci_wallet::{
    AuthorizationCode, AuthorizationCodeTokenRequest, ValidatedIssuance, WalletCredentialRequest,
    WalletStatus,
};
use reallyme_openid_oauth::{
    AuthorizationServerMetadata, PkceVerifier, OAUTH_CLIENT_ATTESTATION_HEADER,
    OAUTH_CLIENT_ATTESTATION_POP_HEADER,
};
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::Value;
use tower::ServiceExt;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::exercise_axum_issuer::{
    response_body, secured_parts, security_headers, state_with_authorization_server_routes,
    RouteTestError, TestResourceAuthorization, ISSUER,
};

const AUTHORIZATION_SERVER: &str = "https://as.example";

#[derive(Deserialize, ZeroizeOnDrop)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    authorization_details: Vec<AuthorizationDetail>,
}

#[derive(Deserialize, ZeroizeOnDrop)]
struct AuthorizationDetail {
    #[serde(rename = "type")]
    kind: String,
    credential_configuration_id: String,
    credential_identifiers: Vec<String>,
}

#[tokio::test]
async fn wallet_requests_preserve_the_bound_servers_and_the_issuer_enforces_the_token_scope(
) -> Result<(), RouteTestError> {
    let mut parts = secured_parts(Some(TestResourceAuthorization::SdJwtPid))?;
    parts.metadata.authorization_servers = Some(vec![AUTHORIZATION_SERVER.to_owned()]);
    parts.oauth_authorization_server = None;
    let issuer_metadata = parts.metadata.clone();
    let issuer = issuer_router(AxumIssuerState::new(parts).map_err(|_| RouteTestError::State)?);
    assert_eq!(
        ValidatedIssuance::wallet_initiated(&issuer_metadata, ISSUER.to_owned())
            .err()
            .map(|error| error.status()),
        Some(WalletStatus::InvalidAuthorizationServer)
    );
    let issuance =
        ValidatedIssuance::wallet_initiated(&issuer_metadata, AUTHORIZATION_SERVER.to_owned())
            .map_err(|_| RouteTestError::State)?;
    let code = AuthorizationCode::new(SecretString::from("test-code".to_owned()))
        .map_err(|_| RouteTestError::Oauth)?;
    let verifier = PkceVerifier::new(SecretString::from(
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_owned(),
    ))
    .map_err(|_| RouteTestError::Oauth)?;
    let token_request = AuthorizationCodeTokenRequest::new(
        &issuance,
        &code,
        "https://wallet.example/cb".to_owned(),
        &verifier,
        Some("client-1".to_owned()),
    )
    .map_err(|_| RouteTestError::Oauth)?;
    let authorization_metadata = AuthorizationServerMetadata::parse_json(
        r#"{"issuer":"https://as.example","authorization_endpoint":"https://as.example/authorize","token_endpoint":"https://as.example/token"}"#,
    ).map_err(|_| RouteTestError::Json)?;
    assert_eq!(
        token_request.authorization_server(),
        authorization_metadata.issuer
    );
    let token_endpoint = authorization_metadata
        .token_endpoint
        .as_deref()
        .ok_or(RouteTestError::State)?;
    let token_path = bound_path(token_endpoint, token_request.authorization_server())?;
    let authorization_server = issuer_router(state_with_authorization_server_routes()?);
    let result = authorization_server
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(token_path)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header("dpop", "dpop-proof")
                .header(OAUTH_CLIENT_ATTESTATION_HEADER, "attestation")
                .body(Body::from(token_form(&token_request)?))
                .map_err(|_| RouteTestError::Request)?,
        )
        .await
        .map_err(|_| RouteTestError::Response)?;
    assert_eq!(result.status(), StatusCode::OK);
    let body = Zeroizing::new(response_body(result).await?);
    let token: TokenResponse = serde_json::from_str(&body).map_err(|_| RouteTestError::Json)?;
    assert_eq!(token.token_type, "DPoP");
    let detail = token
        .authorization_details
        .first()
        .ok_or(RouteTestError::Response)?;
    assert_eq!(detail.kind, "openid_credential");
    assert_eq!(detail.credential_configuration_id, "pid");
    let identifier = detail
        .credential_identifiers
        .first()
        .ok_or(RouteTestError::Response)?;

    let denied =
        credential_status(issuer.clone(), &issuance, &token, "pid-mdoc-credential-1").await?;
    assert_eq!(denied, StatusCode::FORBIDDEN);
    let issued = credential_status(issuer, &issuance, &token, identifier).await?;
    assert_eq!(issued, StatusCode::OK);
    Ok(())
}

async fn credential_status(
    issuer: Router,
    issuance: &ValidatedIssuance,
    token: &TokenResponse,
    id: &str,
) -> Result<StatusCode, RouteTestError> {
    let headers = security_headers("https://issuer.example/credential")?;
    let request = WalletCredentialRequest::for_credential_identifier(
        issuance,
        id.to_owned(),
        Some(Proofs {
            jwt: vec!["a.b.c".to_owned()],
            di_vp: Vec::new(),
            attestation: Vec::new(),
        }),
        None,
        Some(headers.dpop),
    )
    .map_err(|_| RouteTestError::Request)?;
    assert_eq!(request.credential_issuer(), ISSUER);
    let path = bound_path(request.credential_endpoint(), request.credential_issuer())?;
    let dpop = request.dpop_proof_jwt().ok_or(RouteTestError::Request)?;
    let body = request
        .plaintext_json()
        .map_err(|_| RouteTestError::Request)?;
    let authorization =
        Zeroizing::new([token.token_type.as_str(), " ", token.access_token.as_str()].concat());
    let result = issuer
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(path)
                .header(CONTENT_TYPE, "application/json")
                .header(AUTHORIZATION, authorization.as_str())
                .header("dpop", dpop)
                .header(OAUTH_CLIENT_ATTESTATION_HEADER, headers.client_attestation)
                .header(
                    OAUTH_CLIENT_ATTESTATION_POP_HEADER,
                    headers.client_attestation_pop,
                )
                .body(Body::from(body.as_str().to_owned()))
                .map_err(|_| RouteTestError::Request)?,
        )
        .await
        .map_err(|_| RouteTestError::Response)?;
    Ok(result.status())
}

fn bound_path(endpoint: &str, origin: &str) -> Result<String, RouteTestError> {
    let endpoint = Url::parse(endpoint).map_err(|_| RouteTestError::State)?;
    assert_eq!(endpoint.origin().ascii_serialization(), origin);
    Ok(endpoint.path().to_owned())
}

fn token_form(request: &AuthorizationCodeTokenRequest) -> Result<String, RouteTestError> {
    let Value::Object(mut fields) =
        serde_json::to_value(request).map_err(|_| RouteTestError::Json)?
    else {
        return Err(RouteTestError::Request);
    };
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    for (name, value) in &mut fields {
        let Value::String(value) = value else {
            return Err(RouteTestError::Request);
        };
        form.append_pair(name, value);
        value.zeroize();
    }
    Ok(form.finish())
}
