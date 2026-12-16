// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Nonce binding at the verified proof provider boundary.

use super::{
    authorization, credential_config, credential_request, handle_credential_request,
    preflight_credential_request, proof_receipt, verified_proof, CountingIssuer,
    CountingNonceManager, IssuerResult, IssuerStatus, Ordering, ProofAlgorithm, ProofKind,
    ProofVerificationContext, ProofVerifier, Proofs, Value, VerifiedProofSet, TEST_NONCE,
};

/// Exercise the adapter boundary with an already verified JWT or DI VP.
struct ChallengeVerifier {
    kind: ProofKind,
    challenge: Option<&'static str>,
}

impl ProofVerifier for ChallengeVerifier {
    fn verify(&self, _: &Proofs, _: &ProofVerificationContext) -> IssuerResult<VerifiedProofSet> {
        VerifiedProofSet::new(
            vec![proof_receipt(self.kind, self.challenge, 1)?],
            Vec::new(),
        )
    }
}

#[test]
fn endpoint_challenge_policy_applies_to_jwt_and_di_vp() {
    for kind in [ProofKind::Jwt, ProofKind::DiVp] {
        let (request, mut config) = challenge_request(kind);
        for required in [true, false] {
            config.nonce_required = required;
            for challenge in [None, Some(""), Some(TEST_NONCE)] {
                let verifier = ChallengeVerifier { kind, challenge };
                let store = CountingNonceManager::default();
                let issuer = CountingIssuer::default();
                let accepted = challenge == Some(TEST_NONCE) || (!required && challenge.is_none());
                let expected = (!accepted).then_some(IssuerStatus::InvalidNonce);
                let preflight = preflight_credential_request(
                    &authorization(),
                    &request,
                    &config,
                    &verifier,
                    11,
                );
                assert_eq!(preflight.err().map(|error| error.status()), expected);
                let result = handle_credential_request(
                    &authorization(),
                    &request,
                    &config,
                    &verifier,
                    &issuer,
                    &store,
                    11,
                );
                assert_eq!(result.err().map(|error| error.status()), expected);
                assert_eq!(issuer.issue_count(), usize::from(accepted));
                assert_eq!(
                    store.consume_count.load(Ordering::SeqCst),
                    usize::from(challenge == Some(TEST_NONCE))
                );
            }
        }
    }
}

#[test]
fn mixed_batch_nonces_are_rejected_before_consumption() {
    let mut request = credential_request(Some(TEST_NONCE));
    request.proofs = Some(Proofs {
        jwt: vec![TEST_NONCE.to_owned(), "nonce-2".to_owned()],
        di_vp: Vec::new(),
        attestation: Vec::new(),
    });
    let mut config = credential_config();
    config.max_batch_size = Some(2);
    let nonce_manager = CountingNonceManager::default();

    let result = handle_credential_request(
        &authorization(),
        &request,
        &config,
        &MixedNonceProofVerifier,
        &CountingIssuer::default(),
        &nonce_manager,
        11,
    );

    assert_eq!(
        result.err().map(|error| error.status()),
        Some(IssuerStatus::InvalidNonce)
    );
    assert_eq!(nonce_manager.consume_count.load(Ordering::SeqCst), 0);
}

struct MixedNonceProofVerifier;

impl ProofVerifier for MixedNonceProofVerifier {
    fn verify(
        &self,
        _proofs: &Proofs,
        _context: &ProofVerificationContext,
    ) -> IssuerResult<VerifiedProofSet> {
        VerifiedProofSet::new(
            vec![
                verified_proof(TEST_NONCE, 1)?,
                verified_proof("nonce-2", 2)?,
            ],
            Vec::new(),
        )
    }
}

#[test]
fn etsi_endpoint_rejects_inconsistent_nonce_configuration() {
    let mut config = credential_config();
    config.credential_request_profile =
        openid4vci_issuer::CredentialRequestProfile::EtsiTs119472Part3;
    config.nonce_required = false;
    let verifier = ChallengeVerifier {
        kind: ProofKind::Jwt,
        challenge: None,
    };
    let result = preflight_credential_request(
        &authorization(),
        &credential_request(None),
        &config,
        &verifier,
        11,
    );
    assert_eq!(
        result.err().map(|error| error.status()),
        Some(IssuerStatus::InvalidProofPolicy)
    );
}

fn challenge_request(
    kind: ProofKind,
) -> (super::CredentialRequest, super::CredentialEndpointConfig) {
    let mut request = credential_request(None);
    let mut config = credential_config();
    if kind == ProofKind::DiVp {
        request.proofs = Some(Proofs {
            jwt: Vec::new(),
            di_vp: vec![Value::Object(Default::default())],
            attestation: Vec::new(),
        });
        config.proof_type_policies.insert(
            kind,
            openid4vci_issuer::ProofTypeEndpointPolicy {
                accepted_algorithms: vec![ProofAlgorithm::Es256],
                key_attestation_policy: None,
            },
        );
    }
    (request, config)
}

#[test]
fn partial_di_vp_receipts_never_consume_or_issue() {
    let (mut request, mut config) = challenge_request(ProofKind::DiVp);
    if let Some(proofs) = &mut request.proofs {
        proofs.di_vp.push(Value::Object(Default::default()));
    }
    config.max_batch_size = Some(2);
    for required in [false, true] {
        config.nonce_required = required;
        let verifier = ChallengeVerifier {
            kind: ProofKind::DiVp,
            challenge: required.then_some(TEST_NONCE),
        };
        let store = CountingNonceManager::default();
        let issuer = CountingIssuer::default();
        let result = handle_credential_request(
            &authorization(),
            &request,
            &config,
            &verifier,
            &issuer,
            &store,
            11,
        );
        assert_eq!(
            result.err().map(|error| error.status()),
            Some(IssuerStatus::InvalidProof)
        );
        assert_eq!(issuer.issue_count(), 0);
        assert_eq!(store.consume_count.load(Ordering::SeqCst), 0);
    }
}
