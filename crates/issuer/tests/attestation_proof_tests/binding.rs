// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Issuer receipt checks over validated attestation fixtures.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use openid4vci_attestation::{
    verify_key_attestation, BindingKeyAlgorithm, KeyAttestationAlgorithm, KeyAttestationJwt,
    KeyAttestationTemporalPolicy, KeyAttestationValidationContext, VerifiedBindingKey,
    VerifiedKeyAttestation,
};
use openid4vci_issuer::{
    handle_credential_request, preflight_credential_request, ConfirmationJwk,
    CredentialEndpointConfig, CredentialIssuer, CredentialRequestProfile, IssuanceAuthorization,
    IssuanceOutcome, IssuerError, IssuerResult, IssuerStatus, NonceManager, ProofAlgorithm,
    ProofKind, ProofVerificationContext, ProofVerifier, VerifiedProof, VerifiedProofSet,
};
use openid4vci_types::{CredentialRequest, CredentialSelector, Proofs};
use serde_json::Value;

use super::{
    attested_key, key_attestation_jwt_with_keys, AcceptingTrustVerifier, AttestationProofTestError,
    ISSUER,
};

const NOW: i64 = 1_700_000_000;

fn verified_attestation(
    keys: Vec<Value>,
) -> Result<VerifiedKeyAttestation, AttestationProofTestError> {
    let compact = KeyAttestationJwt::new(key_attestation_jwt_with_keys(Some("nonce-1"), keys)?)
        .map_err(|_| AttestationProofTestError::Attestation)?;
    let context = KeyAttestationValidationContext {
        nonce_required: true,
        expected_nonce: Some("nonce-1".to_owned()),
        temporal_policy: KeyAttestationTemporalPolicy::new(NOW, 300, 60, true)
            .map_err(|_| AttestationProofTestError::Attestation)?,
        accepted_algorithms: vec![KeyAttestationAlgorithm::Es256],
    };
    verify_key_attestation(&compact, &context, &AcceptingTrustVerifier)
        .map_err(|_| AttestationProofTestError::Attestation)
}

fn key_at(attestation: &VerifiedKeyAttestation, index: usize) -> IssuerResult<&VerifiedBindingKey> {
    attestation
        .attested_keys()
        .get(index)
        .ok_or(IssuerError::new(IssuerStatus::InvalidProof))
}

fn binding_proof(
    kind: ProofKind,
    jwk: Value,
    key: &VerifiedBindingKey,
) -> IssuerResult<VerifiedProof> {
    let algorithm = match key.algorithm() {
        BindingKeyAlgorithm::P256 => ProofAlgorithm::Es256,
        BindingKeyAlgorithm::Secp256K1 => ProofAlgorithm::Es256k,
        BindingKeyAlgorithm::Ed25519 => ProofAlgorithm::EdDsa,
    };
    VerifiedProof::new(
        kind,
        Some("nonce-1".to_owned()),
        None,
        None,
        None,
        Some(jwk),
        Some(ConfirmationJwk {
            algorithm,
            public_key: key.public_key_bytes(),
            key_id: None,
        }),
    )
}

#[test]
fn receipt_requires_both_representations_to_match_the_attested_key(
) -> Result<(), AttestationProofTestError> {
    for (jwk_matches, normalized_matches) in [(true, true), (false, true), (true, false)] {
        let attestation = verified_attestation(vec![attested_key("key-1")])?;
        let unrelated = verified_attestation(vec![attested_key("key-2")])?;
        let first = key_at(&attestation, 0)?;
        let second = key_at(&unrelated, 0)?;
        let mut jwk = if jwk_matches {
            first.public_jwk().clone()
        } else {
            second.public_jwk().clone()
        };
        // Metadata can differ across JOSE and attestation receipts for the same key.
        jwk["kid"] = Value::String("proof-key".to_owned());
        jwk["alg"] = Value::String(if jwk_matches { "ES256" } else { "EdDSA" }.to_owned());
        let proof = binding_proof(
            ProofKind::Jwt,
            jwk,
            if normalized_matches { first } else { second },
        )?;
        let set = VerifiedProofSet::new(vec![proof], vec![attestation])?;
        assert_eq!(
            set.includes_key_attestation(),
            jwk_matches && normalized_matches
        );
    }
    Ok(())
}

#[test]
fn full_jwt_coverage_requires_each_proofs_own_attestation() -> Result<(), AttestationProofTestError>
{
    for swapped in [false, true] {
        let first_attestation = verified_attestation(vec![attested_key("key-1")])?;
        let second_attestation = verified_attestation(vec![attested_key("key-2")])?;
        let first = key_at(&first_attestation, 0)?;
        let second = key_at(&second_attestation, 0)?;
        let proofs = vec![
            binding_proof(ProofKind::Jwt, first.public_jwk().clone(), first)?,
            binding_proof(ProofKind::Jwt, second.public_jwk().clone(), second)?,
        ];
        let attestations = if swapped {
            vec![second_attestation, first_attestation]
        } else {
            vec![first_attestation, second_attestation]
        };
        assert_eq!(
            VerifiedProofSet::new(proofs, attestations)?.includes_key_attestation(),
            !swapped
        );
    }
    Ok(())
}

#[test]
fn direct_attestation_requires_the_attested_key_order() -> Result<(), AttestationProofTestError> {
    for reversed in [false, true] {
        let attestation = verified_attestation(vec![attested_key("key-1"), attested_key("key-2")])?;
        let first = key_at(&attestation, usize::from(reversed))?;
        let second = key_at(&attestation, usize::from(!reversed))?;
        let proofs = vec![
            binding_proof(ProofKind::Attestation, first.public_jwk().clone(), first)?,
            binding_proof(ProofKind::Attestation, second.public_jwk().clone(), second)?,
        ];
        let set = VerifiedProofSet::new(proofs, vec![attestation])?;
        assert_eq!(set.includes_key_attestation(), !reversed);
    }
    Ok(())
}

struct AttestationReceiptVerifier {
    substituted: bool,
}

#[derive(Default)]
struct ObserveNonce(AtomicBool);

impl NonceManager for ObserveNonce {
    fn issue(&self, _now_unix: u64, _ttl_seconds: u64) -> IssuerResult<String> {
        Err(IssuerError::new(IssuerStatus::InvalidRequest))
    }

    fn consume(&self, _nonce: &str, _partition: &[u8; 32], _now_unix: u64) -> IssuerResult<()> {
        self.0.store(true, Ordering::Relaxed);
        Ok(())
    }
}

#[derive(Default)]
struct ObserveIssuance(Cell<bool>);

impl CredentialIssuer for ObserveIssuance {
    fn issue(
        &self,
        _authorization: &IssuanceAuthorization,
        _request: &CredentialRequest,
        _selector: &CredentialSelector,
        _verified_proofs: Option<&VerifiedProofSet>,
    ) -> IssuerResult<IssuanceOutcome> {
        self.0.set(true);
        Err(IssuerError::new(IssuerStatus::EncodingFailed))
    }
}

impl ProofVerifier for AttestationReceiptVerifier {
    fn verify(
        &self,
        _proofs: &Proofs,
        _context: &ProofVerificationContext,
    ) -> IssuerResult<VerifiedProofSet> {
        let attestation = verified_attestation(vec![attested_key("key-1")])
            .map_err(|_| IssuerError::new(IssuerStatus::InvalidProof))?;
        let key = key_at(&attestation, 0)?;
        let jwk = if self.substituted {
            attested_key("key-2")
        } else {
            key.public_jwk().clone()
        };
        let proof = binding_proof(ProofKind::Jwt, jwk, key)?;
        VerifiedProofSet::new(vec![proof], vec![attestation])
    }
}

#[test]
fn required_attestation_rejects_uncovered_keys_before_nonce_consumption_or_issuance(
) -> IssuerResult<()> {
    let authorization =
        IssuanceAuthorization::new("pid".to_owned(), "subject".to_owned(), [0; 32])?;
    let config = CredentialEndpointConfig {
        credential_issuer: ISSUER.to_owned(),
        proof_required: false,
        accepted_proof_algorithms: vec![ProofAlgorithm::Es256],
        accepted_attestation_proof_algorithms: Vec::new(),
        key_attestation_required: true,
        key_attestation_policy: None,
        key_attestation_local_policy: None,
        proof_type_policies: BTreeMap::new(),
        max_batch_size: None,
        response_encryption_required: false,
        response_encryption_metadata: None,
        nonce_required: true,
        request_encryption_required: false,
        credential_request_profile: CredentialRequestProfile::OpenId4Vci,
    };
    let mut request = CredentialRequest {
        credential_configuration_id: Some("pid".to_owned()),
        credential_identifier: None,
        proofs: None,
        credential_response_encryption: None,
        reallyme_zk_v1_issuance: None,
    };
    let verifier = AttestationReceiptVerifier { substituted: false };
    let result =
        preflight_credential_request(&authorization, &request, &config, &verifier, 1_700_000_000);
    assert_eq!(
        result.err().map(|error| error.status()),
        Some(IssuerStatus::ProofRequired)
    );
    request.proofs = Some(Proofs {
        jwt: vec!["a.b.c".to_owned()],
        di_vp: Vec::new(),
        attestation: Vec::new(),
    });
    assert!(
        preflight_credential_request(&authorization, &request, &config, &verifier, 1_700_000_000)?
            .includes_key_attestation
    );
    let substituted = AttestationReceiptVerifier { substituted: true };
    let result = preflight_credential_request(
        &authorization,
        &request,
        &config,
        &substituted,
        1_700_000_000,
    );
    assert_eq!(
        result.err().map(|error| error.status()),
        Some(IssuerStatus::InvalidProof)
    );
    // An uncovered key must fail before the endpoint mutates nonce state.
    let nonce_manager = ObserveNonce::default();
    let issuer = ObserveIssuance::default();
    let result = handle_credential_request(
        &authorization,
        &request,
        &config,
        &substituted,
        &issuer,
        &nonce_manager,
        1_700_000_000,
    );
    assert_eq!(
        result.err().map(|error| error.status()),
        Some(IssuerStatus::InvalidProof)
    );
    assert!(!nonce_manager.0.load(Ordering::Relaxed));
    assert!(!issuer.0.get());
    Ok(())
}
