// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure endpoint functions for issuer flows.

use openid4vci_types::{
    CredentialRequest, CredentialResponse, CredentialResponseEncryption, CredentialSelector,
    DeferredCredentialRequest, NonceResponse, NotificationRequest,
};

use crate::authorization::IssuanceAuthorization;
use crate::credential_policy::CredentialEndpointConfig;
use crate::encode::validate_response_credential_count_with_verified_proofs;
use crate::encrypt::{
    require_encrypted_request_for_response_encryption, validate_response_encryption_parameters,
    CredentialRequestInput, CredentialResponseBody, CredentialResponseEncryptor,
    DeferredCredentialRequestInput,
};
use crate::error::{IssuerError, IssuerResult, IssuerStatus};
use crate::nonce::{NonceManager, MAX_NONCE_TTL_SECONDS};
use crate::proof::{ProofVerifier, VerifiedProof, VerifiedProofSet};
use crate::validate_credential_request::{
    specialize_unknown_credential, validate_and_verify_credential_request,
};

/// Side-effect-free credential request validation summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRequestPreflight {
    /// Credential target selected by the request.
    pub selector: CredentialSelector,
    /// Number of credential-binding keys accepted by proof verification.
    pub binding_key_count: u32,
    /// Number of proof entries accepted by proof verification.
    pub verified_proof_count: u32,
    /// Whether verified attestation covers every credential-binding key.
    pub includes_key_attestation: bool,
    /// Whether the wallet requested encrypted credential responses.
    pub response_encryption_requested: bool,
}

/// Issues credentials after request and proof validation.
pub trait CredentialIssuer {
    /// Issues or defers the requested credential.
    ///
    /// For multiple verified binding keys, the provider must issue one
    /// credential per key in verified order. Use
    /// [`VerifiedProofSet::issue_in_public_jwk_order`] for JWK binding or
    /// [`VerifiedProofSet::issue_in_confirmation_key_order`] for normalized keys.
    /// This is the same provider boundary used by composed product hosts; HTTP
    /// and conformance adapters must not reimplement credential issuance.
    fn issue(
        &self,
        authorization: &IssuanceAuthorization,
        request: &CredentialRequest,
        selector: &CredentialSelector,
        verified_proofs: Option<&VerifiedProofSet>,
    ) -> IssuerResult<IssuanceOutcome>;
}

/// Resolves a deferred credential transaction.
pub trait DeferredIssuer {
    /// Returns a final or still-deferred response for the transaction.
    /// A pending response must repeat the requested transaction identifier.
    /// Response encryption is deliberately selected from the current Deferred
    /// Credential Request, as required by OpenID4VCI 1.0 §9.1.
    fn resolve_deferred(
        &self,
        authorization: &IssuanceAuthorization,
        transaction_id: &str,
    ) -> IssuerResult<DeferredResolution>;
}

/// Result of resolving a deferred transaction.
#[derive(Debug, Clone, PartialEq)]
pub struct DeferredResolution {
    /// Final or still-pending issuance state.
    pub outcome: IssuanceOutcome,
}

impl DeferredResolution {
    /// Creates a resolution that preserves the original encryption commitment.
    #[must_use]
    pub const fn new(outcome: IssuanceOutcome) -> Self {
        Self { outcome }
    }
}

/// Handles idempotent notification events.
pub trait NotificationHandler {
    /// Records or ignores an idempotent wallet notification.
    fn handle_notification(&self, request: &NotificationRequest) -> IssuerResult<()>;
}

/// Output of issuer credential issuance logic.
#[derive(Debug, Clone, PartialEq)]
pub enum IssuanceOutcome {
    /// Credential issuance is complete.
    Immediate(CredentialResponse),
    /// Credential issuance is deferred or still pending.
    Deferred(CredentialResponse),
}

impl IssuanceOutcome {
    /// Returns the contained credential response.
    #[must_use]
    pub fn into_response(self) -> CredentialResponse {
        match self {
            Self::Immediate(response) | Self::Deferred(response) => response,
        }
    }
}

/// Implements the dedicated Nonce Endpoint.
///
/// The freshly generated `c_nonce` carries an authenticated expiry so the
/// Credential Endpoint can later confirm that this issuer created it and
/// consume it exactly once (OpenID4VCI 1.0 §7).
pub fn handle_nonce_request(
    nonce_manager: &dyn NonceManager,
    now_unix: u64,
    ttl_seconds: u64,
) -> IssuerResult<NonceResponse> {
    if ttl_seconds == 0 || ttl_seconds > MAX_NONCE_TTL_SECONDS {
        return Err(IssuerError::new(IssuerStatus::InvalidRequest));
    }
    let nonce = nonce_manager.issue(now_unix, ttl_seconds)?;
    NonceResponse::new(nonce).map_err(|_| IssuerError::new(IssuerStatus::InvalidRequest))
}

/// Validate the entire batch before touching replay state. Even when metadata
/// permits omission, a supplied challenge must be authenticated and consumed.
fn common_proof_nonce<'a>(
    mut nonces: impl Iterator<Item = Option<&'a str>>,
    required: bool,
) -> IssuerResult<Option<&'a str>> {
    let first = nonces
        .next()
        .ok_or(IssuerError::new(IssuerStatus::InvalidNonce))?;
    if (required && first.is_none())
        || first.is_some_and(|value| value.trim().is_empty() || value.chars().any(char::is_control))
        || nonces.any(|value| value != first)
    {
        return Err(IssuerError::new(IssuerStatus::InvalidNonce));
    }
    Ok(first)
}

pub(crate) fn consume_bound_nonce<'a>(
    nonces: impl Iterator<Item = Option<&'a str>>,
    required: bool,
    consume: impl FnOnce(&str) -> IssuerResult<()>,
) -> IssuerResult<()> {
    match common_proof_nonce(nonces, required)? {
        Some(nonce) => consume(nonce),
        None => Ok(()),
    }
}

/// Implements the Credential Endpoint as pure business logic.
///
/// Supplied proof nonces are consumed once before issuance. Without a
/// Nonce Endpoint, the host must enforce its own authorization replay policy.
pub fn handle_credential_request(
    authorization: &IssuanceAuthorization,
    request: &CredentialRequest,
    config: &CredentialEndpointConfig,
    proof_verifier: &dyn ProofVerifier,
    issuer: &dyn CredentialIssuer,
    nonce_manager: &dyn NonceManager,
    now_unix: u64,
) -> IssuerResult<CredentialResponse> {
    enforce_request_transport(
        request.credential_response_encryption.is_some(),
        config.request_encryption_required,
        false,
    )?;
    if config.response_encryption_required {
        return Err(IssuerError::new(IssuerStatus::EncryptionRequired));
    }
    issue_credential_request(
        authorization,
        request,
        config,
        proof_verifier,
        issuer,
        nonce_manager,
        now_unix,
    )
}

fn issue_credential_request(
    authorization: &IssuanceAuthorization,
    request: &CredentialRequest,
    config: &CredentialEndpointConfig,
    proof_verifier: &dyn ProofVerifier,
    issuer: &dyn CredentialIssuer,
    nonce_manager: &dyn NonceManager,
    now_unix: u64,
) -> IssuerResult<CredentialResponse> {
    let validated = validate_and_verify_credential_request(
        authorization,
        request,
        config,
        proof_verifier,
        now_unix,
    );
    let ((_, verified), outcome) = dispatch_credential_issuance(
        validated,
        |(_, verified)| {
            if let Some(verified) = verified {
                consume_bound_nonce(
                    verified.proofs().iter().map(VerifiedProof::nonce),
                    config.nonce_required,
                    |nonce| {
                        nonce_manager.consume(nonce, authorization.rate_limit_partition(), now_unix)
                    },
                )?;
            }
            Ok(())
        },
        |(selector, verified)| {
            issuer
                .issue(authorization, request, selector, verified.as_ref())
                .map_err(|error| specialize_unknown_credential(error, selector))
        },
    )?;
    let response = outcome.into_response();
    response
        .validate()
        .map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))?;
    validate_response_credential_count_with_verified_proofs(request, verified.as_ref(), &response)?;
    Ok(response)
}

/// Runs the issuance callback after request validation and nonce consumption.
pub(crate) fn dispatch_credential_issuance<Request, Output>(
    validated: IssuerResult<Request>,
    consume: impl FnOnce(&Request) -> IssuerResult<()>,
    issue: impl FnOnce(&Request) -> IssuerResult<Output>,
) -> IssuerResult<(Request, Output)> {
    let validated = validated?;
    consume(&validated)?;
    let output = issue(&validated)?;
    Ok((validated, output))
}

fn respond_to_request(
    response_encryption: Option<&CredentialResponseEncryption>,
    config: &CredentialEndpointConfig,
    was_decrypted: bool,
    encryptor: &dyn CredentialResponseEncryptor,
    respond: impl FnOnce() -> IssuerResult<CredentialResponse>,
) -> IssuerResult<CredentialResponseBody> {
    dispatch_response_encryption(
        response_encryption,
        ResponseEncryptionPolicy {
            request_encryption_required: config.request_encryption_required,
            request_was_decrypted: was_decrypted,
            response_encryption_required: config.response_encryption_required,
        },
        |encryption| {
            validate_response_encryption_parameters(
                encryption,
                config.response_encryption_metadata.as_ref(),
            )?;
            encryptor.validate_parameters(encryption)
        },
        respond,
        |response, encryption| match encryption {
            Some(encryption) => {
                let deferred = response.transaction_id.is_some();
                let encrypted = encryptor.encrypt_response(&response, encryption)?;
                Ok(CredentialResponseBody::Jwt {
                    encrypted,
                    deferred,
                })
            }
            None => Ok(CredentialResponseBody::Json(response)),
        },
    )
}

pub(crate) struct ResponseEncryptionPolicy {
    pub(crate) request_encryption_required: bool,
    pub(crate) request_was_decrypted: bool,
    pub(crate) response_encryption_required: bool,
}

/// Validates the current request's parameters before issuance or resolution.
/// The response uses the same borrow across the state-changing operation.
pub(crate) fn dispatch_response_encryption<Parameters, Response, Output>(
    current_encryption: Option<&Parameters>,
    policy: ResponseEncryptionPolicy,
    validate: impl FnOnce(&Parameters) -> IssuerResult<()>,
    respond: impl FnOnce() -> IssuerResult<Response>,
    encode: impl FnOnce(Response, Option<&Parameters>) -> IssuerResult<Output>,
) -> IssuerResult<Output> {
    enforce_request_transport(
        current_encryption.is_some(),
        policy.request_encryption_required,
        policy.request_was_decrypted,
    )?;
    match current_encryption {
        Some(encryption) => validate(encryption)?,
        None if policy.response_encryption_required => {
            return Err(IssuerError::new(IssuerStatus::EncryptionRequired));
        }
        None => {}
    }
    let response = respond()?;
    encode(response, current_encryption)
}

/// Implements the Credential Endpoint and returns the transport response body.
// Keep authorization, nonce consumption, and response encryption explicit at
// the endpoint boundary so callers can enforce their ordering.
#[allow(clippy::too_many_arguments)]
pub fn handle_credential_request_body(
    authorization: &IssuanceAuthorization,
    input: &CredentialRequestInput,
    config: &CredentialEndpointConfig,
    proof_verifier: &dyn ProofVerifier,
    issuer: &dyn CredentialIssuer,
    encryptor: &dyn CredentialResponseEncryptor,
    nonce_manager: &dyn NonceManager,
    now_unix: u64,
) -> IssuerResult<CredentialResponseBody> {
    let request = input.request();
    respond_to_request(
        request.credential_response_encryption.as_ref(),
        config,
        input.was_decrypted(),
        encryptor,
        || {
            issue_credential_request(
                authorization,
                request,
                config,
                proof_verifier,
                issuer,
                nonce_manager,
                now_unix,
            )
        },
    )
}

/// Validates a Credential Request and verifies proofs without issuing.
pub fn preflight_credential_request(
    authorization: &IssuanceAuthorization,
    request: &CredentialRequest,
    config: &CredentialEndpointConfig,
    proof_verifier: &dyn ProofVerifier,
    now_unix: u64,
) -> IssuerResult<CredentialRequestPreflight> {
    if config.request_encryption_required || request.credential_response_encryption.is_some() {
        return Err(IssuerError::new(IssuerStatus::EncryptionRequired));
    }
    let (selector, verified) = validate_and_verify_credential_request(
        authorization,
        request,
        config,
        proof_verifier,
        now_unix,
    )?;
    let (binding_key_count, verified_proof_count, includes_key_attestation) = match verified {
        Some(proofs) => {
            // Preflight enforces the same batch shape without reserving or
            // consuming replay state. Issuance re-verifies the request.
            common_proof_nonce(
                proofs.proofs().iter().map(VerifiedProof::nonce),
                config.nonce_required,
            )?;
            (
                proofs.binding_key_count(),
                u32::try_from(proofs.proofs().len())
                    .map_err(|_| IssuerError::new(IssuerStatus::InvalidProof))?,
                proofs.includes_key_attestation(),
            )
        }
        None => (0, 0, false),
    };
    Ok(CredentialRequestPreflight {
        selector,
        binding_key_count,
        verified_proof_count,
        includes_key_attestation,
        response_encryption_requested: request.credential_response_encryption.is_some(),
    })
}

fn resolve_deferred_credential_request(
    authorization: &IssuanceAuthorization,
    request: &DeferredCredentialRequest,
    issuer: &dyn DeferredIssuer,
) -> IssuerResult<CredentialResponse> {
    request
        .validate()
        .map_err(|_| IssuerError::new(IssuerStatus::InvalidRequest))?;
    let resolution = issuer.resolve_deferred(authorization, &request.transaction_id)?;
    let response = resolution.outcome.into_response();
    response
        .validate()
        .map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))?;
    // OpenID4VCI 1.0 §9.2 binds a pending response to the current poll. Check
    // the resolver output before it can be serialized or encrypted.
    if response
        .transaction_id
        .as_deref()
        .is_some_and(|transaction_id| transaction_id != request.transaction_id.as_str())
    {
        return Err(IssuerError::new(IssuerStatus::EncodingFailed));
    }
    Ok(response)
}

/// Implements the Deferred Credential Endpoint and returns the transport response body.
pub fn handle_deferred_credential_request_body(
    authorization: &IssuanceAuthorization,
    input: &DeferredCredentialRequestInput,
    config: &CredentialEndpointConfig,
    issuer: &dyn DeferredIssuer,
    encryptor: &dyn CredentialResponseEncryptor,
) -> IssuerResult<CredentialResponseBody> {
    let request = input.request();
    respond_to_request(
        request.credential_response_encryption.as_ref(),
        config,
        input.was_decrypted(),
        encryptor,
        || resolve_deferred_credential_request(authorization, request, issuer),
    )
}

pub(crate) fn enforce_request_transport(
    response_encryption_requested: bool,
    request_encryption_required: bool,
    request_was_decrypted: bool,
) -> IssuerResult<()> {
    if request_encryption_required && !request_was_decrypted {
        return Err(IssuerError::new(IssuerStatus::EncryptionRequired));
    }
    require_encrypted_request_for_response_encryption(
        response_encryption_requested,
        request_was_decrypted,
    )
}

/// Implements the Notification Endpoint as pure business logic.
pub fn handle_notification_request(
    request: &NotificationRequest,
    handler: &dyn NotificationHandler,
) -> IssuerResult<()> {
    request
        .validate()
        .map_err(|_| IssuerError::new(IssuerStatus::InvalidRequest))?;
    handler.handle_notification(request)
}
