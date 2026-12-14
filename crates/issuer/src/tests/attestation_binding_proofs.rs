// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded proofs for key-specific attestation coverage and batch order.

use std::cell::Cell;

use crate::proof::map_binding_keys_in_order;
use crate::validate_credential_request::enforce_key_attestation;
use crate::{IssuerError, IssuerStatus, ProofAlgorithm};

use super::super::verify::issue_for_keys;
use super::{covers_binding_keys, same_binding_key, AttestationLayout, BindingKey, JwkCoordinates};

#[kani::proof]
#[kani::unwind(5)]
fn attestation_binds_both_key_representations_and_algorithm() {
    let normalized_key: u8 = kani::any();
    let other_key: u8 = kani::any();
    let x_matches: bool = kani::any();
    let y_matches: bool = kani::any();
    let curve_matches: bool = kani::any();
    let type_matches: bool = kani::any();
    let algorithm_matches: bool = kani::any();
    let has_y: bool = kani::any();
    let proof_bytes = [normalized_key];
    let attested_bytes = [other_key];
    let proof = BindingKey {
        jwk: JwkCoordinates {
            key_type: if type_matches { "EC" } else { "OKP" },
            curve: if curve_matches { "p" } else { "k" },
            x: if x_matches { "x" } else { "z" },
            y: has_y.then_some(if y_matches { "y" } else { "z" }),
        },
        algorithm: if algorithm_matches {
            ProofAlgorithm::Es256
        } else {
            ProofAlgorithm::Es256k
        },
        bytes: &proof_bytes,
    };
    let attested = BindingKey {
        jwk: JwkCoordinates {
            key_type: "EC",
            curve: "p",
            x: "x",
            y: Some("y"),
        },
        algorithm: ProofAlgorithm::Es256,
        bytes: &attested_bytes,
    };

    assert!(
        same_binding_key(proof, attested)
            == (normalized_key == other_key
                && x_matches
                && y_matches
                && curve_matches
                && type_matches
                && algorithm_matches
                && has_y)
    );
}

#[kani::proof]
#[kani::unwind(5)]
fn required_attestation_covers_each_jwt_proof_with_its_own_receipt() {
    let proofs: [u8; 2] = kani::any();
    let receipts: [[u8; 2]; 2] = kani::any();
    let proof_count = if kani::any() { 1 } else { 2 };
    let receipt_count = usize::from(kani::any::<bool>()) + usize::from(kani::any::<bool>());
    let required: bool = kani::any();
    let covered = covers_binding_keys(
        &proofs[..proof_count],
        &receipts[..receipt_count],
        AttestationLayout::PerProof,
        |receipt| receipt.as_slice(),
        |proof, key| proof == key,
    );
    let expected = proof_count == receipt_count
        && (proofs[0] == receipts[0][0] || proofs[0] == receipts[0][1])
        && (proof_count == 1 || proofs[1] == receipts[1][0] || proofs[1] == receipts[1][1]);
    assert!(covered == expected);
    let result = enforce_key_attestation(required, covered);
    assert!(result.is_ok() == (!required || expected));
    if let Err(error) = result {
        assert!(error.status() == IssuerStatus::InvalidProof);
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn shared_attestation_covers_exactly_the_binding_keys_in_attested_order() {
    let proofs: [u8; 2] = kani::any();
    let receipts: [[u8; 2]; 2] = kani::any();
    let proof_count = usize::from(kani::any::<bool>()) + usize::from(kani::any::<bool>());
    let receipt_count = usize::from(kani::any::<bool>()) + usize::from(kani::any::<bool>());
    let covered = covers_binding_keys(
        &proofs[..proof_count],
        &receipts[..receipt_count],
        AttestationLayout::Shared,
        |receipt| receipt.as_slice(),
        |proof, key| proof == key,
    );
    let expected = receipt_count == 1 && proof_count == 2 && proofs == receipts[0];
    assert!(covered == expected);
    assert!(enforce_key_attestation(true, covered).is_ok() == expected);
}

#[kani::proof]
#[kani::unwind(6)]
fn batch_issuance_preserves_verified_key_order() {
    let keys: [u8; 2] = kani::any();
    let ordered = [&keys[0], &keys[1]];
    let calls = Cell::new(0_usize);
    let issued = issue_for_keys(&ordered, |key| {
        let index = calls.get();
        calls.set(
            index
                .checked_add(1)
                .ok_or(IssuerError::new(IssuerStatus::InvalidProof))?,
        );
        Ok((index, *key))
    });
    match issued {
        Ok(credentials) => {
            assert!(calls.get() == 2);
            assert!(credentials.as_slice() == [(0, keys[0]), (1, keys[1])]);
        }
        Err(_) => panic!("a signer must receive each verified key in order"),
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn batch_mapping_rejects_wrong_cardinality_and_stops_on_the_first_error() {
    let keys: [u8; 2] = kani::any();
    let count = usize::from(kani::any::<bool>()) + usize::from(kani::any::<bool>());
    let expected = usize::from(kani::any::<bool>()) + usize::from(kani::any::<bool>());
    let rejected_key: Option<u8> = kani::any();
    let calls = Cell::new(0_usize);
    let encoded = map_binding_keys_in_order(&keys[..count], expected, |key| {
        let next = calls
            .get()
            .checked_add(1)
            .ok_or(IssuerError::new(IssuerStatus::EncodingFailed))?;
        calls.set(next);
        if rejected_key == Some(*key) {
            return Err(IssuerError::new(IssuerStatus::EncodingFailed));
        }
        Ok(*key)
    });
    if count == 0 || count != expected {
        assert!(encoded.err().map(|error| error.status()) == Some(IssuerStatus::InvalidProof));
        assert!(calls.get() == 0);
        return;
    }
    let first_rejection = keys[..count]
        .iter()
        .position(|key| Some(*key) == rejected_key);
    match encoded {
        Ok(credentials) => {
            assert!(first_rejection.is_none());
            assert!(calls.get() == count);
            assert!(credentials == keys[..count]);
        }
        Err(error) => {
            assert!(first_rejection.and_then(|index| index.checked_add(1)) == Some(calls.get()));
            assert!(error.status() == IssuerStatus::EncodingFailed);
        }
    }
}
