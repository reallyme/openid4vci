// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Handles OpenID4VCI and OAuth HTTP routes.

use axum::body::Body;
use axum::extract::{OriginalUri, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::Response;
use openid4vci_issuer::{
    handle_credential_request_body, handle_deferred_credential_request_body, handle_nonce_request,
    handle_notification_request,
};
use openid4vci_types::{IssuerProblemStatus, NotificationRequest, ProblemDetails, ProblemType};

use crate::serve_oauth::{parse_oauth_form, OAuthHttpError, OAuthHttpErrorReason};
use crate::validate_http_security::{
    validate_http_security, HttpSecurityError, HttpSecurityValidation,
};

use super::configure::AxumIssuerState;
use super::dispatch_credential_request::{dispatch_credential_request, CredentialDispatchError};
use super::dispatch_protected_request::{dispatch_protected_request, ProtectedDispatchError};
use super::respond::{
    authorization_error_response, cacheable_json_response, cacheable_jwt_response,
    credential_error_response, credential_response_body, deferred_credential_error_response,
    invalid_token_response, issuer_problem_details, json_response, metadata_jwt_requested,
    no_content_response, notification_error_response, oauth_error_response,
    oauth_form_error_response, oauth_headers, problem_response, read_json_body, read_oauth_form,
    read_request_body, redirect_response, request_body_is_encrypted,
};

pub(crate) async fn get_issuer_metadata(
    State(state): State<AxumIssuerState>,
    headers: HeaderMap,
) -> Response {
    // Credential Issuer Metadata is public and cacheable (OpenID4VCI 1.0 §11.2).
    if metadata_jwt_requested(&headers) {
        if let Some(signer) = &state.metadata_signer {
            return match signer.sign_metadata(&state.metadata, state.clock.now_unix()) {
                Ok(signed) => cacheable_jwt_response(StatusCode::OK, signed.as_str().to_owned()),
                Err(_) => problem_response(ProblemDetails::new(ProblemType::ServerError, None)),
            };
        }
    }
    match state.metadata.to_json() {
        Ok(body) => cacheable_json_response(StatusCode::OK, body),
        Err(_) => problem_response(ProblemDetails::new(ProblemType::ServerError, None)),
    }
}

pub(crate) async fn get_oauth_authorization_server_metadata(
    State(state): State<AxumIssuerState>,
) -> Response {
    match state.authorization_server_metadata {
        Some(metadata) => match metadata.to_json() {
            Ok(body) => cacheable_json_response(StatusCode::OK, body),
            Err(_) => problem_response(ProblemDetails::new(ProblemType::ServerError, None)),
        },
        None => problem_response(ProblemDetails::new(ProblemType::ServerError, None)),
    }
}

pub(crate) async fn get_openid_metadata(State(state): State<AxumIssuerState>) -> Response {
    get_oauth_authorization_server_metadata(State(state)).await
}

pub(crate) async fn post_pushed_authorization_request(
    State(state): State<AxumIssuerState>,
    request: Request<Body>,
) -> Response {
    let headers = match oauth_headers(request.headers()) {
        Ok(headers) => headers,
        Err(error) => return oauth_error_response(error),
    };
    let parameters = match read_oauth_form(request, state.max_body_bytes).await {
        Ok(parameters) => parameters,
        Err(error) => return oauth_form_error_response(error),
    };
    let Some(service) = state.oauth_authorization_server.as_ref() else {
        return oauth_error_response(OAuthHttpError::new(
            OAuthHttpErrorReason::AuthorizationServerUnavailable,
        ));
    };
    if let Some(response) = invalid_authorization_details(&state, &parameters) {
        return response;
    }
    match service.pushed_authorization_request(&headers, &parameters) {
        Ok(value) => match value.to_json() {
            Ok(body) => json_response(StatusCode::CREATED, body),
            Err(_) => problem_response(ProblemDetails::new(ProblemType::ServerError, None)),
        },
        Err(error) => oauth_error_response(error),
    }
}

pub(crate) async fn get_authorize(
    State(state): State<AxumIssuerState>,
    request: Request<Body>,
) -> Response {
    let parameters =
        match parse_oauth_form(request.uri().query().map(str::as_bytes).unwrap_or_default()) {
            Ok(parameters) => parameters,
            Err(error) => return oauth_error_response(error),
        };
    let Some(service) = state.oauth_authorization_server.as_ref() else {
        return oauth_error_response(OAuthHttpError::new(
            OAuthHttpErrorReason::AuthorizationServerUnavailable,
        ));
    };
    if let Some(response) = invalid_authorization_details(&state, &parameters) {
        return response;
    }
    match service.authorize(&parameters) {
        Ok(value) => redirect_response(value.location()),
        Err(error) => authorization_error_response(error),
    }
}

pub(crate) async fn post_token(
    State(state): State<AxumIssuerState>,
    request: Request<Body>,
) -> Response {
    let headers = match oauth_headers(request.headers()) {
        Ok(headers) => headers,
        Err(error) => return oauth_error_response(error),
    };
    let parameters = match read_oauth_form(request, state.max_body_bytes).await {
        Ok(parameters) => parameters,
        Err(error) => return oauth_form_error_response(error),
    };
    let Some(service) = state.oauth_authorization_server.as_ref() else {
        return oauth_error_response(OAuthHttpError::new(
            OAuthHttpErrorReason::AuthorizationServerUnavailable,
        ));
    };
    if let Some(response) = invalid_authorization_details(&state, &parameters) {
        return response;
    }
    match service.token(&headers, &parameters) {
        Ok(value) => match value.to_json() {
            Ok(body) => json_response(StatusCode::OK, body),
            Err(_) => problem_response(ProblemDetails::new(ProblemType::ServerError, None)),
        },
        Err(error) => oauth_error_response(error),
    }
}

fn invalid_authorization_details(
    state: &AxumIssuerState,
    parameters: &crate::serve_oauth::OAuthParameters,
) -> Option<Response> {
    let details = parameters.get("authorization_details")?;
    state
        .metadata
        .validate_openid_credential_authorization_details(details)
        .err()
        .map(|_| {
            oauth_error_response(OAuthHttpError::new(
                OAuthHttpErrorReason::InvalidAuthorizationDetails,
            ))
        })
}

pub(crate) async fn post_nonce(State(state): State<AxumIssuerState>) -> Response {
    // The Nonce Endpoint is unauthenticated by design (OpenID4VCI 1.0 §7), so it
    // is intentionally not gated by `validate_http_security`.
    let issued_at = now_unix(&state);
    match handle_nonce_request(
        state.nonce_manager.as_ref(),
        issued_at,
        state.nonce_ttl_seconds,
    )
    .and_then(|nonce| {
        nonce.to_json().map_err(|_| {
            openid4vci_issuer::IssuerError::new(openid4vci_issuer::IssuerStatus::EncodingFailed)
        })
    }) {
        Ok(body) => json_response(StatusCode::OK, body),
        Err(error) => problem_response(issuer_problem_details(error)),
    }
}

/// Current Unix time as a non-negative second count for store expiry math.
pub(crate) fn now_unix(state: &AxumIssuerState) -> u64 {
    u64::try_from(state.clock.now_unix()).unwrap_or(0)
}

/// Enforces the configured DPoP and wallet-attestation policy for a protected
/// endpoint before the request body is consumed.
pub(crate) fn enforce_http_security(
    state: &AxumIssuerState,
    headers: &HeaderMap,
    uri: &axum::http::Uri,
) -> Result<zeroize::Zeroizing<String>, HttpSecurityError> {
    validate_http_security(
        &state.http_security,
        HttpSecurityValidation {
            dpop_verifier: state.dpop_verifier.as_ref(),
            attestation_verifier: state.attestation_client_authentication_verifier.as_ref(),
            attestation_evidence_recorder: state.wallet_attestation_evidence_recorder.as_ref(),
            access_token_validator: &state.access_token_validator,
            issuer: &state.metadata.credential_issuer,
            headers,
            uri,
        },
        state.clock.now_unix(),
    )
}

fn http_security_error_response(state: &AxumIssuerState, error: HttpSecurityError) -> Response {
    match error {
        HttpSecurityError::InvalidAccessToken => {
            invalid_token_response(state.http_security.dpop.is_some())
        }
        HttpSecurityError::Policy(problem) => problem_response(problem),
    }
}

pub(crate) async fn post_credential(
    State(state): State<AxumIssuerState>,
    OriginalUri(original_uri): OriginalUri,
    request: Request<Body>,
) -> Response {
    let security = enforce_http_security(&state, request.headers(), &original_uri);
    let request_was_encrypted = request_body_is_encrypted(request.headers());
    match dispatch_credential_request(
        security,
        async {
            read_request_body(request, &state, request_was_encrypted)
                .await?
                .parse_credential_request()
                .map_err(issuer_problem_details)
        },
        |access_token, input| {
            let selector = input.request().selector().map_err(|error| {
                CredentialDispatchError::Credential(ProblemDetails::from_error(error, None))
            })?;
            state
                .access_token_validator
                .authorize_credential_request(access_token, &selector)
                .map_err(CredentialDispatchError::from)
        },
        |configuration_id| state.credential_configs.get(configuration_id),
        |authorization, input, config| {
            handle_credential_request_body(
                authorization,
                input,
                config,
                state.proof_verifier.as_ref(),
                state.credential_issuer.as_ref(),
                state.response_encryptor.as_ref(),
                state.nonce_manager.as_ref(),
                now_unix(&state),
            )
            .and_then(credential_response_body)
            .map_err(issuer_problem_details)
        },
    )
    .await
    {
        Ok(response) => response,
        Err(CredentialDispatchError::Security(error)) => {
            http_security_error_response(&state, error)
        }
        Err(CredentialDispatchError::Credential(problem)) => credential_error_response(problem),
        Err(CredentialDispatchError::Authorization(error)) => oauth_error_response(error),
        Err(CredentialDispatchError::UnknownConfiguration) => credential_error_response(
            ProblemDetails::from_issuer_status(IssuerProblemStatus::UnsupportedCredential, None),
        ),
        Err(CredentialDispatchError::UnknownIdentifier) => {
            credential_error_response(ProblemDetails::from_issuer_status(
                IssuerProblemStatus::UnknownCredentialIdentifier,
                None,
            ))
        }
        Err(CredentialDispatchError::InsufficientAuthorization) => oauth_error_response(
            OAuthHttpError::new(OAuthHttpErrorReason::InsufficientAuthorization),
        ),
    }
}

pub(crate) async fn post_deferred_credential(
    State(state): State<AxumIssuerState>,
    OriginalUri(original_uri): OriginalUri,
    request: Request<Body>,
) -> Response {
    let security = enforce_http_security(&state, request.headers(), &original_uri);
    match dispatch_protected_request(
        security,
        async {
            let request_was_encrypted = request_body_is_encrypted(request.headers());
            read_request_body(request, &state, request_was_encrypted)
                .await?
                .parse_deferred_credential_request()
                .map_err(issuer_problem_details)
        },
        |access_token, input| {
            state
                .access_token_validator
                .authorize_deferred_credential_request(
                    access_token,
                    &input.request().transaction_id,
                )
        },
        |authorization, input| {
            let config = state
                .credential_configs
                .get(authorization.credential_configuration_id())
                .ok_or_else(|| {
                    ProblemDetails::from_issuer_status(
                        IssuerProblemStatus::UnsupportedCredential,
                        None,
                    )
                })?;
            handle_deferred_credential_request_body(
                &authorization,
                &input,
                config,
                state.deferred_issuer.as_ref(),
                state.response_encryptor.as_ref(),
            )
            .and_then(credential_response_body)
            .map_err(issuer_problem_details)
        },
    )
    .await
    {
        Ok(response) => response,
        Err(ProtectedDispatchError::Security(error)) => http_security_error_response(&state, error),
        Err(ProtectedDispatchError::Authorization(error)) => oauth_error_response(error),
        Err(ProtectedDispatchError::Request(problem)) => {
            deferred_credential_error_response(problem)
        }
    }
}

pub(crate) async fn post_notification(
    State(state): State<AxumIssuerState>,
    OriginalUri(original_uri): OriginalUri,
    request: Request<Body>,
) -> Response {
    // The Notification Endpoint is an OAuth protected resource (OpenID4VCI 1.0
    // §11.1), so it is sender-constrained under the same policy as issuance.
    let security = enforce_http_security(&state, request.headers(), &original_uri);
    match dispatch_protected_request(
        security,
        async {
            let body = read_json_body(request, state.max_body_bytes).await?;
            NotificationRequest::parse_json(&body)
                .map_err(|error| ProblemDetails::from_error(error, None))
        },
        |access_token, notification| {
            state
                .access_token_validator
                .authorize_notification_request(access_token, &notification.notification_id)
        },
        |(), notification| {
            handle_notification_request(&notification, state.notification_handler.as_ref())
                .map_err(issuer_problem_details)
        },
    )
    .await
    {
        // OpenID4VCI 1.0 §11.2 requires 204 No Content on success.
        Ok(()) => no_content_response(),
        Err(ProtectedDispatchError::Security(error)) => http_security_error_response(&state, error),
        Err(ProtectedDispatchError::Authorization(error)) => oauth_error_response(error),
        Err(ProtectedDispatchError::Request(problem)) => notification_error_response(problem),
    }
}
