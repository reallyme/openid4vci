// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Orders authorization and issuance for the protected Credential Endpoint.

use std::future::Future;

use openid4vci_issuer::IssuanceAuthorization;
use openid4vci_types::ProblemDetails;
use zeroize::Zeroizing;

use crate::serve_oauth::OAuthHttpError;
use crate::validate_access_token::CredentialAuthorizationDecision;
use crate::validate_http_security::HttpSecurityError;

#[derive(Debug, thiserror::Error)]
pub(super) enum CredentialDispatchError {
    #[error(transparent)]
    Security(#[from] HttpSecurityError),
    #[error("credential_request_failed")]
    Credential(ProblemDetails),
    #[error(transparent)]
    Authorization(#[from] OAuthHttpError),
    #[error("unknown_credential_configuration")]
    UnknownConfiguration,
    #[error("unknown_credential_identifier")]
    UnknownIdentifier,
    #[error("insufficient_authorization")]
    InsufficientAuthorization,
}

/// Poll the body reader only after HTTP security succeeds. Select issuance
/// policy using the configuration approved by the validator for this request.
pub(super) async fn dispatch_credential_request<Input, Config, Output, Issue>(
    security: Result<Zeroizing<String>, HttpSecurityError>,
    read_request: impl Future<Output = Result<Input, ProblemDetails>>,
    authorize: impl FnOnce(
        &str,
        &Input,
    ) -> Result<CredentialAuthorizationDecision, CredentialDispatchError>,
    configuration: impl FnOnce(&str) -> Option<Config>,
    issue: impl FnOnce(IssuanceAuthorization, Input, Config) -> Issue,
) -> Result<Output, CredentialDispatchError>
where
    Issue: Future<Output = Result<Output, ProblemDetails>>,
{
    let token = security?;
    let input = read_request
        .await
        .map_err(CredentialDispatchError::Credential)?;
    let authorization = match authorize(&token, &input)? {
        CredentialAuthorizationDecision::Authorized(context) => context,
        CredentialAuthorizationDecision::UnknownCredentialConfiguration => {
            return Err(CredentialDispatchError::UnknownConfiguration);
        }
        CredentialAuthorizationDecision::UnknownCredentialIdentifier => {
            return Err(CredentialDispatchError::UnknownIdentifier);
        }
        CredentialAuthorizationDecision::InsufficientAuthorization => {
            return Err(CredentialDispatchError::InsufficientAuthorization);
        }
    };
    let config = configuration(authorization.credential_configuration_id())
        .ok_or(CredentialDispatchError::UnknownConfiguration)?;
    issue(authorization, input, config)
        .await
        .map_err(CredentialDispatchError::Credential)
}
