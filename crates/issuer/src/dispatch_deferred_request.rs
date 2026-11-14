// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deferred Credential Endpoint for asynchronous storage providers.

use openid4vci_types::CredentialResponse;

use crate::endpoint::{
    encode_response_body, select_current_response_encryption, validate_encryption,
    ResponseEncryptionPolicy,
};
use crate::{
    CredentialEndpointConfig, CredentialResponseBody, CredentialResponseEncryptor,
    DeferredCredentialRequestInput, DeferredIssuer, DeferredResolution, IssuanceAuthorization,
    IssuerError, IssuerResult, IssuerStatus,
};

/// Implements the Deferred Credential Endpoint for asynchronous storage providers.
pub async fn handle_deferred_credential_request_body_async(
    authorization: &IssuanceAuthorization,
    input: &DeferredCredentialRequestInput,
    config: &CredentialEndpointConfig,
    issuer: &(dyn DeferredIssuer + Sync),
    encryptor: &dyn CredentialResponseEncryptor,
) -> IssuerResult<CredentialResponseBody> {
    let request = input.request();
    let encryption = select_current_response_encryption(
        request.credential_response_encryption.as_ref(),
        ResponseEncryptionPolicy::for_request(config, input.was_decrypted()),
        |encryption| validate_encryption(encryption, config, encryptor),
    )?;
    request
        .validate()
        .map_err(|_| IssuerError::new(IssuerStatus::InvalidRequest))?;
    let resolution = issuer
        .resolve_deferred_async(authorization, &request.transaction_id)
        .await?;
    encode_response_body(
        validate_deferred_resolution(resolution)?,
        encryption,
        encryptor,
    )
}

pub(crate) fn validate_deferred_resolution(
    resolution: DeferredResolution,
) -> IssuerResult<CredentialResponse> {
    let response = resolution.outcome.into_response();
    response
        .validate()
        .map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))?;
    Ok(response)
}

/// Allocated future returned by an asynchronous issuance provider.
pub type IssuerFuture<'a, T> =
    core::pin::Pin<Box<dyn core::future::Future<Output = IssuerResult<T>> + Send + 'a>>;
