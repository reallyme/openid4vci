// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Credential Endpoint regressions using signed JWTs and authenticated nonces.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;

use openid4vci_issuer::{
    handle_credential_request, AuthenticatedNonceManager, CredentialEndpointConfig,
    CredentialIssuer, CredentialRequestProfile, IssuanceAuthorization, IssuanceOutcome,
    IssuerError, IssuerResult, IssuerStatus, JoseJwtProofVerifier, NonceManager, ProofAlgorithm,
    ProofVerificationContext, ProofVerifier, VerifiedProofSet,
};
use openid4vci_types::{
    CredentialEnvelope, CredentialRequest, CredentialResponse, CredentialSelector, Proofs,
};
use reallyme_crypto::hmac::HmacKey;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::{
    context, key_attestation_jwt, proof_jwt_with_key_attestation, proof_jwt_without_nonce,
    public_jwk_value, signed_proof, signed_proof_with_header, JoseProofTestError,
    TrustingKeyAttestationVerifier, ISSUER, NONCE, SEED,
};

const NOW: u64 = 1_700_000_000;
const CLIENT: &str = "wallet-client";
const CONFIGURATION: &str = "pid";
const NONCE_TTL_SECONDS: u64 = 60;
const EXPIRED_NONCE_ISSUED_AT: u64 = 1_699_999_940;

#[test]
fn signed_proof_must_bind_the_request_before_issuance() -> Result<(), JoseProofTestError> {
    let key = HmacKey::from_slice(&[0x93; 32]).map_err(|_| JoseProofTestError::Key)?;
    let nonce_manager = AuthenticatedNonceManager::new(key);
    let nonce = nonce_manager
        .issue(NOW, NONCE_TTL_SECONDS)
        .map_err(|_| JoseProofTestError::Verify)?;
    let expired_nonce = Zeroizing::new(
        nonce_manager
            .issue(EXPIRED_NONCE_ISSUED_AT, NONCE_TTL_SECONDS)
            .map_err(|_| JoseProofTestError::Verify)?,
    );
    let other_key = HmacKey::from_slice(&[0x47; 32]).map_err(|_| JoseProofTestError::Key)?;
    let foreign_nonce = Zeroizing::new(
        AuthenticatedNonceManager::new(other_key)
            .issue(NOW, NONCE_TTL_SECONDS)
            .map_err(|_| JoseProofTestError::Verify)?,
    );
    let claims = json!({
        "aud": ISSUER,
        "iss": CLIENT,
        "nonce": nonce,
        "iat": NOW,
    });
    let authorization =
        IssuanceAuthorization::new(CONFIGURATION.to_owned(), "subject".to_owned(), [0x28; 32])
            .and_then(|grant| grant.with_client_id(CLIENT.to_owned()))
            .map_err(|_| JoseProofTestError::Verify)?;
    let config = config();
    let verifier = JoseJwtProofVerifier::new();
    let issuer = ObserveIssuer::default();
    let issue = |request: &CredentialRequest| {
        handle_credential_request(
            &authorization,
            request,
            &config,
            &verifier,
            &issuer,
            &nonce_manager,
            NOW,
        )
    };
    let valid = jwt_request(signed_proof(claims.clone())?);
    let wrong_family = request(Proofs {
        jwt: Vec::new(),
        di_vp: Vec::new(),
        attestation: vec![signed_proof(claims.clone())?],
    });
    assert_eq!(
        status(issue(&wrong_family)),
        Some(IssuerStatus::InvalidProofPolicy)
    );

    let wrong_type = signed_proof_with_header(
        json!({ "alg": "EdDSA", "typ": "JWT", "jwk": public_jwk_value(&SEED)? }),
        claims.clone(),
    )?;
    assert_eq!(
        status(issue(&jwt_request(wrong_type))),
        Some(IssuerStatus::InvalidProof)
    );

    let mismatches = [
        (
            "aud",
            json!("https://issuer.example/other"),
            IssuerStatus::InvalidProof,
        ),
        ("aud", Value::Null, IssuerStatus::InvalidProof),
        ("iss", json!("another-client"), IssuerStatus::InvalidProof),
        ("nonce", json!("unknown-nonce"), IssuerStatus::InvalidNonce),
        ("nonce", Value::Null, IssuerStatus::InvalidNonce),
        (
            "nonce",
            json!(foreign_nonce.as_str()),
            IssuerStatus::InvalidNonce,
        ),
        (
            "nonce",
            json!(expired_nonce.as_str()),
            IssuerStatus::InvalidNonce,
        ),
    ];
    for (claim, changed, expected) in mismatches {
        let mut mismatched_claims = claims.clone();
        mismatched_claims[claim] = changed;
        let request = jwt_request(signed_proof(mismatched_claims)?);
        assert_eq!(status(issue(&request)), Some(expected));
    }
    assert_eq!(issuer.0.get(), 0);
    assert_eq!(
        nonce_manager
            .capacity_snapshot(NOW)
            .map(|state| state.consumed_nonces)
            .map_err(|_| JoseProofTestError::Verify)?,
        0
    );

    issue(&valid).map_err(|_| JoseProofTestError::Verify)?;
    assert_eq!(issuer.0.get(), 1);
    assert_eq!(status(issue(&valid)), Some(IssuerStatus::InvalidNonce));
    assert_eq!(issuer.0.get(), 1);
    Ok(())
}

fn status<T>(result: IssuerResult<T>) -> Option<IssuerStatus> {
    result.err().map(|error| error.status())
}

fn jwt_request(jwt: String) -> CredentialRequest {
    request(Proofs {
        jwt: vec![jwt],
        di_vp: Vec::new(),
        attestation: Vec::new(),
    })
}

fn request(proofs: Proofs) -> CredentialRequest {
    CredentialRequest {
        credential_configuration_id: Some(CONFIGURATION.to_owned()),
        credential_identifier: None,
        proofs: Some(proofs),
        credential_response_encryption: None,
        reallyme_zk_v1_issuance: None,
    }
}

fn config() -> CredentialEndpointConfig {
    CredentialEndpointConfig {
        credential_issuer: ISSUER.to_owned(),
        proof_required: true,
        accepted_proof_algorithms: vec![ProofAlgorithm::EdDsa],
        accepted_attestation_proof_algorithms: Vec::new(),
        key_attestation_required: false,
        key_attestation_policy: None,
        key_attestation_local_policy: None,
        proof_type_policies: BTreeMap::new(),
        max_batch_size: None,
        response_encryption_required: false,
        response_encryption_metadata: None,
        nonce_required: true,
        request_encryption_required: false,
        credential_request_profile: CredentialRequestProfile::OpenId4Vci,
    }
}

#[derive(Default)]
struct ObserveIssuer(Cell<u32>);

impl CredentialIssuer for ObserveIssuer {
    fn issue(
        &self,
        _authorization: &IssuanceAuthorization,
        _request: &CredentialRequest,
        _selector: &CredentialSelector,
        _verified_proofs: Option<&VerifiedProofSet>,
    ) -> IssuerResult<IssuanceOutcome> {
        let calls = self
            .0
            .get()
            .checked_add(1)
            .ok_or(IssuerError::new(IssuerStatus::EncodingFailed))?;
        self.0.set(calls);
        CredentialResponse::immediate(
            vec![CredentialEnvelope::compact("credential".to_owned())],
            None,
        )
        .map(IssuanceOutcome::Immediate)
        .map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))
    }
}

#[test]
fn embedded_attestation_omission_requires_explicit_base_policy() -> Result<(), JoseProofTestError> {
    use openid4vci_issuer::EmbeddedAttestationNoncePolicy;
    let strict = JoseJwtProofVerifier::new()
        .with_key_attestation_verifier(Arc::new(TrustingKeyAttestationVerifier));
    let permissive = strict
        .clone()
        .with_embedded_attestation_nonce_policy(EmbeddedAttestationNoncePolicy::AllowOmission);
    for nonce in [None, Some("different"), Some(NONCE)] {
        let attestation = key_attestation_jwt(vec![public_jwk_value(&SEED)?], nonce, true)?;
        let proofs = Proofs {
            jwt: vec![proof_jwt_with_key_attestation(NONCE, attestation)?],
            di_vp: Vec::new(),
            attestation: Vec::new(),
        };
        let mut policy = context(true);
        let verify = |verifier: &JoseJwtProofVerifier, policy: &ProofVerificationContext| {
            verifier
                .verify(&proofs, policy)
                .err()
                .map(|error| error.status())
        };
        assert_eq!(
            verify(&strict, &policy),
            (nonce != Some(NONCE)).then_some(IssuerStatus::InvalidNonce)
        );
        assert_eq!(
            verify(&permissive, &policy),
            (nonce == Some("different")).then_some(IssuerStatus::InvalidNonce)
        );
        if nonce.is_none() {
            policy.credential_request_profile = CredentialRequestProfile::EtsiTs119472Part3;
            assert_eq!(
                verify(&permissive, &policy),
                Some(IssuerStatus::InvalidNonce)
            );
        }
    }
    Ok(())
}

#[test]
fn signed_proof_without_nonce_issues_only_without_endpoint() -> Result<(), JoseProofTestError> {
    let key = HmacKey::from_slice(&[0x93; 32]).map_err(|_| JoseProofTestError::Key)?;
    let manager = AuthenticatedNonceManager::new(key);
    let grant =
        IssuanceAuthorization::new(CONFIGURATION.to_owned(), "subject".to_owned(), [0x28; 32])
            .map_err(|_| JoseProofTestError::Verify)?;
    let request = jwt_request(proof_jwt_without_nonce()?);
    let issuer = ObserveIssuer::default();
    let mut policy = config();
    let issue = |policy: &CredentialEndpointConfig| {
        handle_credential_request(
            &grant,
            &request,
            policy,
            &JoseJwtProofVerifier::new(),
            &issuer,
            &manager,
            NOW,
        )
    };
    assert_eq!(status(issue(&policy)), Some(IssuerStatus::InvalidNonce));
    assert_eq!(issuer.0.get(), 0);
    policy.nonce_required = false;
    issue(&policy).map_err(|_| JoseProofTestError::Verify)?;
    assert_eq!(issuer.0.get(), 1);
    assert_eq!(
        manager
            .capacity_snapshot(NOW)
            .map_err(|_| JoseProofTestError::Verify)?
            .consumed_nonces,
        0
    );
    Ok(())
}
