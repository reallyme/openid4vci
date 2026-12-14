// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sequences HTTP security, request authorization, and protected operations.

use std::future::Future;

use openid4vci_types::ProblemDetails;
use zeroize::Zeroizing;

use crate::serve_oauth::OAuthHttpError;
use crate::validate_http_security::HttpSecurityError;

#[derive(Debug, thiserror::Error)]
pub(super) enum ProtectedDispatchError {
    #[error(transparent)]
    Security(#[from] HttpSecurityError),
    #[error(transparent)]
    Authorization(#[from] OAuthHttpError),
    #[error("protected_request_failed")]
    Request(ProblemDetails),
}

/// Keep body polling and operation dispatch downstream of their respective
/// guards, including when a provider rejects a syntactically valid request.
pub(super) async fn dispatch_protected_request<Input, Authorization, Output>(
    security: Result<Zeroizing<String>, HttpSecurityError>,
    read_request: impl Future<Output = Result<Input, ProblemDetails>>,
    authorize: impl FnOnce(&str, &Input) -> Result<Authorization, OAuthHttpError>,
    execute: impl FnOnce(Authorization, Input) -> Result<Output, ProblemDetails>,
) -> Result<Output, ProtectedDispatchError> {
    let token = security?;
    let input = read_request
        .await
        .map_err(ProtectedDispatchError::Request)?;
    let authorization = authorize(&token, &input)?;
    execute(authorization, input).map_err(ProtectedDispatchError::Request)
}
