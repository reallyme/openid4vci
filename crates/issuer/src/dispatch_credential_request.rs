// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Credential Endpoint for asynchronous issuance providers.

use crate::endpoint::{
    consume_verified_nonces, encode_response_body, select_current_response_encryption,
    validate_credential_issuance_response, validate_encryption, ResponseEncryptionPolicy,
};
use crate::validate_credential_request::{
    specialize_unknown_credential, validate_and_verify_credential_request,
};
use crate::{
    CredentialEndpointConfig, CredentialIssuer, CredentialRequestInput, CredentialResponseBody,
    CredentialResponseEncryptor, IssuanceAuthorization, IssuerResult, NonceManager, ProofVerifier,
};

/// Issues a Credential Response, awaiting the issuance provider only after the
/// transport, proof, and nonce requirements succeed.
#[allow(clippy::too_many_arguments)]
pub async fn handle_credential_request_body_async(
    authorization: &IssuanceAuthorization,
    input: &CredentialRequestInput,
    config: &CredentialEndpointConfig,
    proof_verifier: &(dyn ProofVerifier + Sync),
    issuer: &(dyn CredentialIssuer + Sync),
    encryptor: &dyn CredentialResponseEncryptor,
    nonce_manager: &dyn NonceManager,
    now_unix: u64,
) -> IssuerResult<CredentialResponseBody> {
    let request = input.request();
    let encryption = select_current_response_encryption(
        request.credential_response_encryption.as_ref(),
        ResponseEncryptionPolicy::for_request(config, input.was_decrypted()),
        |parameters| validate_encryption(parameters, config, encryptor),
    )?;
    let (selector, verified) = validate_and_verify_credential_request(
        authorization,
        request,
        config,
        proof_verifier,
        now_unix,
    )?;
    if let Some(proofs) = &verified {
        consume_verified_nonces(proofs, authorization, nonce_manager, now_unix)?;
    }
    let outcome = issuer
        .issue_async(authorization, request, &selector, verified.as_ref())
        .await
        .map_err(|error| specialize_unknown_credential(error, &selector))?;
    let response = validate_credential_issuance_response(request, verified.as_ref(), outcome)?;
    encode_response_body(response, encryption, encryptor)
}
