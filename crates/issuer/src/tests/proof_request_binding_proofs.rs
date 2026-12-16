// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded checks at the JWT proof parser and Credential Endpoint boundaries.

use std::cell::Cell;

use openid4vci_types::CredentialSelector;

use crate::endpoint::{consume_bound_nonce, dispatch_credential_issuance};
use crate::proof::process::validate_proof_jwt_type;
use crate::proof::validate_claim_bindings::validate_proof_claim_bindings;
use crate::validate_credential_request::enforce_verified_proof_family;
use crate::{
    CredentialRequestProfile, IssuerError, IssuerStatus, ProofKind, ProofVerificationContext,
};

const ISSUER: &str = "ia";
const OTHER_ISSUER: &str = "ib";
const CLIENT: &str = "ca";
const OTHER_CLIENT: &str = "cb";
const NONCE: &str = "na";
const OTHER_NONCE: &str = "nb";
const CONFIGURATION: &str = "c";
const NOW: i64 = 1;

#[kani::proof]
#[kani::unwind(24)]
fn jwt_typ_must_identify_a_credential_key_proof() {
    // Include a wrong value of the same length so the test requires the exact
    // media type rather than only the presence or length of the claim.
    let typ = match kani::any::<[bool; 2]>() {
        [false, false] => None,
        [false, true] => Some("JWT"),
        [true, false] => Some("openid4vci-proof+jws"),
        [true, true] => Some("openid4vci-proof+jwt"),
    };
    let expected = if typ == Some("openid4vci-proof+jwt") {
        None
    } else {
        Some(IssuerStatus::InvalidProof)
    };
    assert_eq!(
        validate_proof_jwt_type(typ)
            .err()
            .map(|error| error.status()),
        expected
    );
}

#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(
    zeroize::optimization_barrier,
    crate::credential_policy_proofs::omit_assembly_optimization_barrier
)]
fn issuance_requires_proof_request_bindings() {
    let audience = optional_identity(ISSUER, OTHER_ISSUER);
    let client = optional_identity(CLIENT, OTHER_CLIENT);
    let nonce = optional_identity(NONCE, OTHER_NONCE);
    let anonymous: bool = kani::any();
    let receipt_kind = if kani::any() {
        ProofKind::Jwt
    } else {
        ProofKind::Attestation
    };
    let context = ProofVerificationContext {
        credential_issuer: ISSUER.to_owned(),
        selector: CredentialSelector::ConfigurationId(CONFIGURATION.to_owned()),
        client_id: (!anonymous).then(|| CLIENT.to_owned()),
        accepted_proof_algorithms: Vec::new(),
        nonce_required: true,
        current_time: NOW,
        key_attestation_policy: None,
        credential_request_profile: CredentialRequestProfile::OpenId4Vci,
    };
    // Assume a valid signature over these parsed claims. Keep the verifier's
    // receipt to the fields used in proof-family and nonce checks.
    let validated = validate_proof_claim_bindings(NOW, audience, client, nonce, &context)
        .and_then(|()| enforce_verified_proof_family(std::iter::once(receipt_kind), ProofKind::Jwt))
        .map(|()| nonce);
    let nonce_called = Cell::new(false);
    let issuer_called = Cell::new(false);
    let result = dispatch_credential_issuance(
        validated,
        |nonce_claim| {
            consume_bound_nonce(std::iter::once(*nonce_claim), true, |value| {
                assert!(!nonce_called.replace(true));
                assert_eq!(Some(value), nonce);
                if value != NONCE {
                    return Err(IssuerError::new(IssuerStatus::InvalidNonce));
                }
                Ok(())
            })
        },
        |_| {
            assert!(nonce_called.get());
            assert!(!issuer_called.replace(true));
            Ok(())
        },
    );

    let audience_matches = audience == Some(ISSUER);
    let client_matches = client.is_none() || (!anonymous && client == Some(CLIENT));
    let consumes_nonce =
        audience_matches && client_matches && receipt_kind == ProofKind::Jwt && nonce.is_some();
    let issues = consumes_nonce && nonce == Some(NONCE);
    assert_eq!(nonce_called.get(), consumes_nonce);
    assert_eq!(issuer_called.get(), issues);
    let expected = if nonce.is_none() {
        Some(IssuerStatus::InvalidNonce)
    } else if !audience_matches || !client_matches || receipt_kind != ProofKind::Jwt {
        Some(IssuerStatus::InvalidProof)
    } else if nonce == Some(NONCE) {
        None
    } else {
        Some(IssuerStatus::InvalidNonce)
    };
    assert_eq!(result.err().map(|error| error.status()), expected);
}

#[kani::proof]
#[kani::unwind(6)]
fn issuance_requires_one_nonce_for_the_whole_proof_batch() {
    let required = kani::any::<bool>();
    let first = optional_identity(NONCE, OTHER_NONCE);
    let second = optional_identity(NONCE, OTHER_NONCE);
    let consume_called = Cell::new(false);
    let issue_called = Cell::new(false);
    let result = dispatch_credential_issuance(
        Ok([first, second]),
        |nonces| {
            consume_bound_nonce(nonces.iter().copied(), required, |nonce| {
                assert_eq!(Some(nonce), first);
                assert!(!consume_called.replace(true));
                Ok(())
            })
        },
        |_| {
            assert_eq!(consume_called.get(), first.is_some());
            assert!(!issue_called.replace(true));
            Ok(())
        },
    );
    let expected = (!required || first.is_some()) && first == second;
    assert_eq!(consume_called.get(), expected && first.is_some());
    assert_eq!(issue_called.get(), expected);
    assert_eq!(
        result.err().map(|error| error.status()),
        (!expected).then_some(IssuerStatus::InvalidNonce)
    );
}

fn optional_identity(first: &'static str, second: &'static str) -> Option<&'static str> {
    if kani::any() {
        Some(if kani::any() { first } else { second })
    } else {
        None
    }
}
