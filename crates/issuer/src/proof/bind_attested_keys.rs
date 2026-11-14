// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Associates trusted attestation receipts with the keys used for issuance.

use openid4vci_attestation::{BindingKeyAlgorithm, VerifiedBindingKey, VerifiedKeyAttestation};
use serde_json::Value;
use zeroize::Zeroizing;

use super::verify::{ProofAlgorithm, VerifiedProof};

/// Ordinary JWTs carry one attestation per proof. Direct attestation and ETSI
/// expansion produce one proof receipt for each key in a shared attestation.
#[derive(Clone, Copy)]
pub(super) enum AttestationLayout {
    PerProof,
    Shared,
}

pub(super) fn attestations_cover_proofs(
    proofs: &[VerifiedProof],
    attestations: &[VerifiedKeyAttestation],
    layout: AttestationLayout,
) -> bool {
    covers_binding_keys(
        proofs,
        attestations,
        layout,
        VerifiedKeyAttestation::attested_keys,
        proof_matches_key,
    )
}

fn covers_binding_keys<Proof, Attestation, Key>(
    proofs: &[Proof],
    attestations: &[Attestation],
    layout: AttestationLayout,
    keys: impl Fn(&Attestation) -> &[Key],
    matches_key: impl Fn(&Proof, &Key) -> bool,
) -> bool {
    if proofs.is_empty() {
        return false;
    }
    match layout {
        AttestationLayout::PerProof => {
            proofs.len() == attestations.len()
                && proofs.iter().zip(attestations).all(|(proof, attestation)| {
                    keys(attestation).iter().any(|key| matches_key(proof, key))
                })
        }
        AttestationLayout::Shared => {
            let [attestation] = attestations else {
                return false;
            };
            let keys = keys(attestation);
            proofs.len() == keys.len()
                && proofs
                    .iter()
                    .zip(keys)
                    .all(|(proof, key)| matches_key(proof, key))
        }
    }
}

pub(crate) const fn proof_algorithm(algorithm: BindingKeyAlgorithm) -> ProofAlgorithm {
    match algorithm {
        BindingKeyAlgorithm::P256 => ProofAlgorithm::Es256,
        BindingKeyAlgorithm::Secp256K1 => ProofAlgorithm::Es256k,
        BindingKeyAlgorithm::Ed25519 => ProofAlgorithm::EdDsa,
    }
}

fn proof_matches_key(proof: &VerifiedProof, attested: &VerifiedBindingKey) -> bool {
    let Some((jwk, confirmation)) = proof.public_jwk().zip(proof.confirmation_key()) else {
        return false;
    };
    // SD-JWT and mdoc consume different representations of the proof key.
    // Check both against the same attested key before reporting full coverage.
    let Some(proof_jwk) = jwk_coordinates(jwk) else {
        return false;
    };
    let Some(attested_jwk) = jwk_coordinates(attested.public_jwk()) else {
        return false;
    };
    let attested_bytes = Zeroizing::new(attested.public_key_bytes());
    same_binding_key(
        BindingKey {
            jwk: proof_jwk,
            algorithm: confirmation.algorithm,
            bytes: &confirmation.public_key,
        },
        BindingKey {
            jwk: attested_jwk,
            algorithm: proof_algorithm(attested.algorithm()),
            bytes: &attested_bytes,
        },
    )
}

#[derive(PartialEq, Eq)]
struct JwkCoordinates<'a> {
    key_type: &'a str,
    curve: &'a str,
    x: &'a str,
    y: Option<&'a str>,
}

fn jwk_coordinates(jwk: &Value) -> Option<JwkCoordinates<'_>> {
    Some(JwkCoordinates {
        key_type: jwk.get("kty")?.as_str()?,
        curve: jwk.get("crv")?.as_str()?,
        x: jwk.get("x")?.as_str()?,
        y: match jwk.get("y") {
            Some(y) => Some(y.as_str()?),
            None => None,
        },
    })
}

struct BindingKey<'a> {
    jwk: JwkCoordinates<'a>,
    algorithm: ProofAlgorithm,
    bytes: &'a [u8],
}

fn same_binding_key(proof: BindingKey<'_>, attested: BindingKey<'_>) -> bool {
    proof.algorithm == attested.algorithm
        && proof.bytes == attested.bytes
        && proof.jwk == attested.jwk
}

#[cfg(kani)]
#[path = "../tests/attestation_binding_proofs.rs"]
mod attestation_binding_proofs;
