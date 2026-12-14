// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Credential authorization details admission through the OAuth routes.

#![cfg(feature = "axum")]

use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{CONTENT_TYPE, LOCATION};
use axum::http::{Method, Request, StatusCode};
use axum::response::Response;
use openid4vci_http::{
    issuer_router, AuthorizationResponse, AxumIssuerState, OAuthAuthorizationServer,
    OAuthAuthorizationServerCapabilities, OAuthHttpError, OAuthHttpErrorReason, OAuthHttpResult,
    OAuthParameters, OAuthRequestHeaders, PushedAuthorizationResponse, TokenResponse,
};
use reallyme_openid_oauth::OAUTH_CLIENT_ATTESTATION_HEADER;
use serde_json::{json, Value};
use tower::ServiceExt;

#[path = "support/exercise_axum_issuer.rs"]
mod exercise_axum_issuer;

use exercise_axum_issuer::{parts, response_body, RouteTestError, TestAuthorizationServer, ISSUER};

const AS_ISSUER: &str = "https://as.example/tenant";
const CONTENT_TYPE_FORM: &str = "application/x-www-form-urlencoded";

#[tokio::test]
async fn authorization_routes_accept_optional_claims_and_preserve_extensions(
) -> Result<(), RouteTestError> {
    for details in [
        r#"[{"type":"openid_credential","credential_configuration_id":"pid"}]"#,
        r#"[{"type":"openid_credential","credential_configuration_id":"pid",
             "claims":[{"path":["sample"],"mandatory":true,"profile_attribute":"extension"},
                       {"path":["items",null,"code"]},{"path":["options",0],"mandatory":false}],
             "profile_attribute":{"enabled":true}}]"#,
    ] {
        for (method, route, expected) in [
            (Method::GET, "/authorize", StatusCode::FOUND),
            (Method::POST, "/par", StatusCode::CREATED),
            (Method::POST, "/token", StatusCode::OK),
        ] {
            let response = send_details(method, route, details.to_owned(), None).await?;
            assert_eq!(response.status(), expected);
        }
    }
    Ok(())
}

#[tokio::test]
async fn authorization_routes_reject_missing_type_and_configuration_id_before_grant_dispatch(
) -> Result<(), RouteTestError> {
    for case in [
        r#"[{"credential_configuration_id":"pid"}]"#,
        r#"[{"type":0,"credential_configuration_id":"pid"}]"#,
        r#"[{"type":"openid_credential"}]"#,
        r#"[{"type":"openid_credential","credential_configuration_id":"not-advertised"}]"#,
        r#"[{"type":"openid_credential","credential_configuration_id":null}]"#,
    ] {
        for (method, route) in [
            (Method::GET, "/authorize"),
            (Method::POST, "/par"),
            (Method::POST, "/token"),
        ] {
            let response = send_details(method, route, case.to_owned(), None).await?;
            assert_invalid_authorization_details(response).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn authorization_details_reject_duplicate_extension_members() -> Result<(), RouteTestError> {
    let ambiguous = r#"[{
        "type":"openid_credential",
        "credential_configuration_id":"pid",
        "profile_extension":{"enabled":true,"enabled":false}
    }]"#;
    let response = send_details(Method::POST, "/token", ambiguous.to_owned(), None).await?;
    assert_invalid_authorization_details(response).await
}

#[tokio::test]
async fn authorization_claim_descriptions_must_be_a_nonempty_array_of_objects(
) -> Result<(), RouteTestError> {
    for invalid in [
        Value::Null,
        json!({}),
        json!([]),
        json!([false]),
        json!([null]),
    ] {
        let details = encode_claims(invalid);
        let response = send_details(Method::POST, "/token", details, None).await?;
        assert_invalid_authorization_details(response).await?;
    }
    Ok(())
}

#[tokio::test]
async fn authorization_claim_descriptions_require_nonempty_format_valid_paths(
) -> Result<(), RouteTestError> {
    for invalid in [
        json!({}),
        json!({"path": null}),
        json!({"path":[]}),
        json!({"path":["items", -1]}),
        json!({"path":["items", 0.25]}),
        json!({"path":["items", false]}),
    ] {
        let response = send_details(
            Method::POST,
            "/token",
            encode_claims(json!([invalid])),
            None,
        )
        .await?;
        assert_invalid_authorization_details(response).await?;
    }

    let mdoc = r#"[{"type":"openid_credential","credential_configuration_id":"pid-mdoc",
                   "claims":[{"path":["namespace","element",-1]}]}]"#;
    let accepted = send_details(Method::POST, "/token", mdoc.to_owned(), None).await?;
    assert_eq!(accepted.status(), StatusCode::OK);

    let missing_element = r#"[{"type":"openid_credential","credential_configuration_id":"pid-mdoc",
                              "claims":[{"path":["namespace"]}]}]"#;
    let rejected = send_details(Method::POST, "/token", missing_element.to_owned(), None).await?;
    assert_invalid_authorization_details(rejected).await
}

#[tokio::test]
async fn authorization_claim_descriptions_accept_boolean_mandatory_and_omission(
) -> Result<(), RouteTestError> {
    let response = send_details(
        Method::POST,
        "/token",
        encode_claims(json!([
            {"path":["first"],"mandatory":true},
            {"path":["second"],"mandatory":false},
            {"path":["third"]}
        ])),
        None,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn authorization_claim_descriptions_reject_non_boolean_mandatory(
) -> Result<(), RouteTestError> {
    for mandatory in [Value::Null, json!("false"), json!(0), json!([true])] {
        let response = send_details(
            Method::POST,
            "/token",
            encode_claims(json!([{"path":["sample"],"mandatory":mandatory}])),
            None,
        )
        .await?;
        assert_invalid_authorization_details(response).await?;
    }
    Ok(())
}

#[tokio::test]
async fn authorization_claim_descriptions_reject_ambiguous_claim_paths(
) -> Result<(), RouteTestError> {
    for claims in [
        json!([{"path":["item"]},{"path":["item"]}]),
        json!([{"path":["list",null]},{"path":["list",0]}]),
        json!([{"path":["list",0]},{"path":["list","key"]}]),
    ] {
        let response = send_details(Method::POST, "/token", encode_claims(claims), None).await?;
        assert_invalid_authorization_details(response).await?;
    }
    Ok(())
}

#[tokio::test]
async fn authorization_details_require_exact_issuer_location_when_a_server_is_advertised(
) -> Result<(), RouteTestError> {
    let locations = json!([{
        "type":"openid_credential", "credential_configuration_id":"pid", "locations":[ISSUER]
    }]);
    let response = send_details(
        Method::POST,
        "/token",
        locations.to_string(),
        Some(AS_ISSUER),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);

    let omitted = r#"[{"type":"openid_credential","credential_configuration_id":"pid"}]"#;
    let response =
        send_details(Method::POST, "/token", omitted.to_owned(), Some(AS_ISSUER)).await?;
    assert_invalid_authorization_details(response).await?;

    for incorrect in [
        json!([AS_ISSUER]),
        json!(["https://issuer.example/"]),
        json!(ISSUER),
    ] {
        let details = json!([{
            "type":"openid_credential", "credential_configuration_id":"pid", "locations":incorrect
        }]);
        let response =
            send_details(Method::POST, "/token", details.to_string(), Some(AS_ISSUER)).await?;
        assert_invalid_authorization_details(response).await?;
    }
    Ok(())
}

fn encode_claims(claims: Value) -> String {
    json!([{"type":"openid_credential","credential_configuration_id":"pid","claims":claims}])
        .to_string()
}

async fn assert_invalid_authorization_details(response: Response) -> Result<(), RouteTestError> {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(!response.headers().contains_key(LOCATION));
    let body = response_body(response).await?;
    let error: Value = serde_json::from_str(&body).map_err(|_| RouteTestError::Json)?;
    assert_eq!(
        error.get("error").and_then(Value::as_str),
        Some("invalid_authorization_details")
    );
    Ok(())
}

async fn send_details(
    method: Method,
    route: &str,
    details: String,
    authorization_server: Option<&str>,
) -> Result<Response, RouteTestError> {
    let mut parts = parts()?;
    parts.metadata.authorization_servers =
        authorization_server.map(|issuer| vec![issuer.to_owned()]);
    let mut parameters = url::form_urlencoded::Serializer::new(String::new());
    parameters
        .append_pair("authorization_details", &details)
        .append_pair("client_id", "client-1")
        .append_pair("redirect_uri", "https://wallet.example/cb");
    if route == "/token" {
        parameters
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", "test-code")
            .append_pair(
                "code_verifier",
                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            );
    } else {
        parameters
            .append_pair("response_type", "code")
            .append_pair(
                "code_challenge",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            )
            .append_pair("code_challenge_method", "S256");
    }
    let (uri, body) = if method == Method::GET {
        (format!("{route}?{}", parameters.finish()), Body::empty())
    } else {
        (route.to_owned(), Body::from(parameters.finish()))
    };
    parts.oauth_authorization_server = Some(Arc::new(InspectingAuthorizationServer(details)));
    let state = AxumIssuerState::new(parts).map_err(|_| RouteTestError::State)?;
    issuer_router(state)
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header(CONTENT_TYPE, CONTENT_TYPE_FORM)
                .header("dpop", "dpop-proof")
                .header(OAUTH_CLIENT_ATTESTATION_HEADER, "attestation")
                .body(body)
                .map_err(|_| RouteTestError::Request)?,
        )
        .await
        .map_err(|_| RouteTestError::Response)
}

struct InspectingAuthorizationServer(String);

impl InspectingAuthorizationServer {
    fn verify_original_details(&self, parameters: &OAuthParameters) -> OAuthHttpResult<()> {
        if parameters.get("authorization_details") != Some(&self.0) {
            return Err(OAuthHttpError::new(OAuthHttpErrorReason::InvalidRequest));
        }
        Ok(())
    }
}

impl OAuthAuthorizationServer for InspectingAuthorizationServer {
    fn security_capabilities(&self) -> OAuthAuthorizationServerCapabilities {
        TestAuthorizationServer.security_capabilities()
    }

    fn pushed_authorization_request(
        &self,
        headers: &OAuthRequestHeaders,
        parameters: &OAuthParameters,
    ) -> OAuthHttpResult<PushedAuthorizationResponse> {
        self.verify_original_details(parameters)?;
        TestAuthorizationServer.pushed_authorization_request(headers, parameters)
    }

    fn authorize(&self, parameters: &OAuthParameters) -> OAuthHttpResult<AuthorizationResponse> {
        self.verify_original_details(parameters)?;
        if parameters.get("redirect_uri").map(String::as_str) != Some("https://wallet.example/cb") {
            return Err(OAuthHttpError::new(OAuthHttpErrorReason::InvalidRequest));
        }
        Ok(AuthorizationResponse::redirect(
            "https://wallet.example/cb?code=test-code".to_owned(),
        ))
    }

    fn token(
        &self,
        headers: &OAuthRequestHeaders,
        parameters: &OAuthParameters,
    ) -> OAuthHttpResult<TokenResponse> {
        self.verify_original_details(parameters)?;
        TestAuthorizationServer.token(headers, parameters)
    }
}
