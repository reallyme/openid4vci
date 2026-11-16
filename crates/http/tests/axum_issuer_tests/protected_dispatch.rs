// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use openid4vci_http::{issuer_router, AxumIssuerState};
use openid4vci_issuer::{
    DeferredIssuer, DeferredResolution, IssuanceAuthorization, IssuerResult, NotificationHandler,
};
use openid4vci_types::NotificationRequest;
use reallyme_openid_oauth::{OAUTH_CLIENT_ATTESTATION_HEADER, OAUTH_CLIENT_ATTESTATION_POP_HEADER};
use serde_json::Value;
use tower::ServiceExt;

use super::exercise_axum_issuer::{
    response_body, secured_parts, security_headers, RouteTestError, TestDeferredIssuer,
    TestNotificationHandler, ISSUER,
};

#[derive(Debug, Clone, Copy)]
enum Endpoint {
    Notification,
    Deferred,
}

impl Endpoint {
    const fn path(self) -> &'static str {
        match self {
            Self::Notification => "/notification",
            Self::Deferred => "/deferred_credential",
        }
    }

    const fn body(self, denied: bool) -> &'static str {
        match (self, denied) {
            (Self::Notification, false) => {
                r#"{"notification_id":"notification-1","event":"credential_accepted"}"#
            }
            (Self::Notification, true) => {
                r#"{"notification_id":"unapproved","event":"credential_accepted"}"#
            }
            (Self::Deferred, false) => r#"{"transaction_id":"transaction-1"}"#,
            (Self::Deferred, true) => r#"{"transaction_id":"unapproved"}"#,
        }
    }

    const fn success_status(self) -> StatusCode {
        match self {
            Self::Notification => StatusCode::NO_CONTENT,
            Self::Deferred => StatusCode::OK,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Input {
    MissingAuthorization,
    MalformedAuthorization,
    DuplicateAuthorization,
    DuplicateDpop,
    DuplicateAttestationPop,
    InvalidAccessToken,
    WrongDpopTarget,
    DeniedAuthorization,
    Authorized,
}

impl Input {
    const fn rejection(self) -> Option<(StatusCode, &'static str)> {
        match self {
            Self::MissingAuthorization
            | Self::MalformedAuthorization
            | Self::DuplicateAuthorization
            | Self::InvalidAccessToken => Some((StatusCode::UNAUTHORIZED, "invalid_token")),
            Self::DuplicateDpop | Self::DuplicateAttestationPop | Self::WrongDpopTarget => {
                Some((StatusCode::BAD_REQUEST, "invalid_proof"))
            }
            Self::DeniedAuthorization => Some((StatusCode::FORBIDDEN, "insufficient_scope")),
            Self::Authorized => None,
        }
    }
}

#[derive(Default)]
struct OperationCalls(AtomicUsize);

impl DeferredIssuer for OperationCalls {
    fn resolve_deferred(
        &self,
        authorization: &IssuanceAuthorization,
        transaction_id: &str,
    ) -> IssuerResult<DeferredResolution> {
        self.0.fetch_add(1, Ordering::SeqCst);
        TestDeferredIssuer.resolve_deferred(authorization, transaction_id)
    }
}

impl NotificationHandler for OperationCalls {
    fn handle_notification(&self, request: &NotificationRequest) -> IssuerResult<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        TestNotificationHandler.handle_notification(request)
    }
}

#[tokio::test]
async fn protected_routes_require_every_guard_before_calling_the_operation(
) -> Result<(), RouteTestError> {
    for endpoint in [Endpoint::Notification, Endpoint::Deferred] {
        for input in [
            Input::MissingAuthorization,
            Input::MalformedAuthorization,
            Input::DuplicateAuthorization,
            Input::DuplicateDpop,
            Input::DuplicateAttestationPop,
            Input::InvalidAccessToken,
            Input::WrongDpopTarget,
            Input::DeniedAuthorization,
            Input::Authorized,
        ] {
            let calls = Arc::new(OperationCalls::default());
            let mut parts = secured_parts(None)?;
            parts.notification_handler = calls.clone();
            parts.deferred_issuer = calls.clone();
            let router =
                issuer_router(AxumIssuerState::new(parts).map_err(|_| RouteTestError::State)?);
            let response = router
                .oneshot(request(endpoint, input)?)
                .await
                .map_err(|_| RouteTestError::Response)?;
            if let Some((status, error)) = input.rejection() {
                assert_eq!(response.status(), status, "{endpoint:?} {input:?}");
                let body: Value = serde_json::from_str(&response_body(response).await?)
                    .map_err(|_| RouteTestError::Json)?;
                assert_eq!(
                    body.get("error").and_then(Value::as_str),
                    Some(error),
                    "{endpoint:?} {input:?}"
                );
                assert_eq!(calls.0.load(Ordering::SeqCst), 0, "{endpoint:?} {input:?}");
            } else {
                assert_eq!(response.status(), endpoint.success_status(), "{endpoint:?}");
                assert_eq!(calls.0.load(Ordering::SeqCst), 1, "{endpoint:?}");
            }
        }
    }
    Ok(())
}

fn request(endpoint: Endpoint, input: Input) -> Result<Request<Body>, RouteTestError> {
    let proof_path = if matches!(input, Input::WrongDpopTarget) {
        "/credential"
    } else {
        endpoint.path()
    };
    let headers = security_headers(&[ISSUER, proof_path].concat())?;
    let mut request = Request::builder()
        .method("POST")
        .uri(endpoint.path())
        .header(CONTENT_TYPE, "application/json")
        .header("dpop", &headers.dpop)
        .header(OAUTH_CLIENT_ATTESTATION_HEADER, &headers.client_attestation)
        .header(
            OAUTH_CLIENT_ATTESTATION_POP_HEADER,
            &headers.client_attestation_pop,
        );
    request = match input {
        Input::MissingAuthorization => request,
        Input::MalformedAuthorization => request.header(AUTHORIZATION, "DPoP access token"),
        Input::DuplicateAuthorization => request
            .header(AUTHORIZATION, &headers.authorization)
            .header(AUTHORIZATION, &headers.authorization),
        Input::DuplicateDpop => request
            .header(AUTHORIZATION, &headers.authorization)
            .header("dpop", &headers.dpop),
        Input::DuplicateAttestationPop => request
            .header(AUTHORIZATION, &headers.authorization)
            .header(
                OAUTH_CLIENT_ATTESTATION_POP_HEADER,
                &headers.client_attestation_pop,
            ),
        Input::InvalidAccessToken => request.header(AUTHORIZATION, "DPoP unknown-token"),
        _ => request.header(AUTHORIZATION, &headers.authorization),
    };
    request
        .body(Body::from(
            endpoint.body(matches!(input, Input::DeniedAuthorization)),
        ))
        .map_err(|_| RouteTestError::Request)
}
