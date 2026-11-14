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
use crate::dispatch_deferred_request::validate_deferred_resolution;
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

    /// Issues or defers a credential using an asynchronous provider.
    fn issue_async<'a>(
        &'a self,
        authorization: &'a IssuanceAuthorization,
        request: &'a CredentialRequest,
        selector: &'a CredentialSelector,
        verified_proofs: Option<&'a VerifiedProofSet>,
    ) -> crate::IssuerFuture<'a, IssuanceOutcome>
    where
        Self: Sync,
    {
        Box::pin(async move { self.issue(authorization, request, selector, verified_proofs) })
    }
}

/// Resolves a deferred credential transaction.
pub trait DeferredIssuer {
    /// Returns a final or still-deferred response for the transaction.
    /// Response encryption is deliberately selected from the current Deferred
    /// Credential Request, as required by OpenID4VCI 1.0 §9.1.
    fn resolve_deferred(
        &self,
        authorization: &IssuanceAuthorization,
        transaction_id: &str,
    ) -> IssuerResult<DeferredResolution>;

    /// Resolves a poll without blocking the runtime when backed by asynchronous storage.
    fn resolve_deferred_async<'a>(
        &'a self,
        authorization: &'a IssuanceAuthorization,
        transaction_id: &'a str,
    ) -> crate::IssuerFuture<'a, DeferredResolution>
    where
        Self: Sync,
    {
        Box::pin(async move { self.resolve_deferred(authorization, transaction_id) })
    }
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

/// Requires every proof in a batch to carry the same `c_nonce`, then consumes
/// that nonce exactly once. Comparing the complete proof set before mutation
/// prevents a mixed-nonce request from burning several valid nonce records.
/// This is the server-managed nonce freshness mechanism required by
/// OpenID4VCI 1.0 Final Appendix F.4.
pub(crate) fn consume_verified_nonces(
    verified: &VerifiedProofSet,
    authorization: &IssuanceAuthorization,
    nonce_manager: &dyn NonceManager,
    now_unix: u64,
) -> IssuerResult<()> {
    consume_bound_nonce(
        verified.proofs().iter().map(VerifiedProof::nonce),
        |nonce| nonce_manager.consume(nonce, authorization.rate_limit_partition(), now_unix),
    )
}

/// Passes a common, present proof nonce to the replay boundary once.
pub(crate) fn consume_bound_nonce<'a>(
    mut nonces: impl Iterator<Item = Option<&'a str>>,
    consume: impl FnOnce(&str) -> IssuerResult<()>,
) -> IssuerResult<()> {
    let nonce = nonces
        .next()
        .flatten()
        .ok_or(IssuerError::new(IssuerStatus::InvalidNonce))?;
    if nonces.any(|value| value != Some(nonce)) {
        return Err(IssuerError::new(IssuerStatus::InvalidNonce));
    }
    consume(nonce)
}

/// Implements the Credential Endpoint as pure business logic.
///
/// Verified proof nonces are consumed single-use through `nonce_manager` before
/// issuance, so a captured Credential Request cannot be replayed.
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
                consume_verified_nonces(verified, authorization, nonce_manager, now_unix)?;
            }
            Ok(())
        },
        |(selector, verified)| {
            issuer
                .issue(authorization, request, selector, verified.as_ref())
                .map_err(|error| specialize_unknown_credential(error, selector))
        },
    )?;
    validate_credential_issuance_response(request, verified.as_ref(), outcome)
}

pub(crate) fn validate_credential_issuance_response(
    request: &CredentialRequest,
    verified: Option<&VerifiedProofSet>,
    outcome: IssuanceOutcome,
) -> IssuerResult<CredentialResponse> {
    let response = outcome.into_response();
    response
        .validate()
        .map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))?;
    validate_response_credential_count_with_verified_proofs(request, verified, &response)?;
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
        ResponseEncryptionPolicy::for_request(config, was_decrypted),
        |encryption| validate_encryption(encryption, config, encryptor),
        respond,
        |response, encryption| encode_response_body(response, encryption, encryptor),
    )
}

pub(crate) fn validate_encryption(
    encryption: &CredentialResponseEncryption,
    config: &CredentialEndpointConfig,
    encryptor: &dyn CredentialResponseEncryptor,
) -> IssuerResult<()> {
    validate_response_encryption_parameters(
        encryption,
        config.response_encryption_metadata.as_ref(),
    )?;
    encryptor.validate_parameters(encryption)
}

pub(crate) fn encode_response_body(
    response: CredentialResponse,
    encryption: Option<&CredentialResponseEncryption>,
    encryptor: &dyn CredentialResponseEncryptor,
) -> IssuerResult<CredentialResponseBody> {
    let Some(encryption) = encryption else {
        return Ok(CredentialResponseBody::Json(response));
    };
    let deferred = response.transaction_id.is_some();
    let encrypted = encryptor.encrypt_response(&response, encryption)?;
    Ok(CredentialResponseBody::Jwt {
        encrypted,
        deferred,
    })
}

pub(crate) struct ResponseEncryptionPolicy {
    pub(crate) request_encryption_required: bool,
    pub(crate) request_was_decrypted: bool,
    pub(crate) response_encryption_required: bool,
}

impl ResponseEncryptionPolicy {
    pub(crate) fn for_request(config: &CredentialEndpointConfig, was_decrypted: bool) -> Self {
        Self {
            request_encryption_required: config.request_encryption_required,
            request_was_decrypted: was_decrypted,
            response_encryption_required: config.response_encryption_required,
        }
    }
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
    let encryption = select_current_response_encryption(current_encryption, policy, validate)?;
    let response = respond()?;
    encode(response, encryption)
}

pub(crate) fn select_current_response_encryption<Parameters>(
    current_encryption: Option<&Parameters>,
    policy: ResponseEncryptionPolicy,
    validate: impl FnOnce(&Parameters) -> IssuerResult<()>,
) -> IssuerResult<Option<&Parameters>> {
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
    Ok(current_encryption)
}

/// Implements the Credential Endpoint and returns the transport response body.
// Keep security-sensitive collaborators explicit at this pure boundary. A
// generic service bag would make authorization, nonce consumption, and
// encryption-order review less transparent.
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
        Some(proofs) => (
            proofs.binding_key_count(),
            u32::try_from(proofs.proofs().len())
                .map_err(|_| IssuerError::new(IssuerStatus::InvalidProof))?,
            proofs.includes_key_attestation(),
        ),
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
    validate_deferred_resolution(resolution)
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
