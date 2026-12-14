// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Credential proof parsing and verification.

mod attestation_policy;
mod bind_attested_keys;
mod process;
mod validate_claim_bindings;
mod verify;

#[cfg(kani)]
#[path = "../tests/proof_request_binding_proofs.rs"]
mod proof_request_binding_proofs;

pub use attestation_policy::{KeyAttestationLocalPolicy, KeyAttestationPolicy};
pub(crate) use bind_attested_keys::proof_algorithm;
#[cfg(feature = "identity-jose")]
pub(crate) use process::UnverifiedProofKeyBinding;
pub use process::{
    validate_common_proof_claims, CompactProofJwtParser, UnverifiedProofClaims,
    DEFAULT_MAX_PROOF_JWT_BYTES, PROOF_JWT_TYP,
};
pub(crate) use verify::map_binding_keys_in_order;
pub use verify::{
    ConfirmationJwk, CredentialRequestProfile, ProofAlgorithm, ProofKind, ProofVerificationContext,
    ProofVerifier, VerifiedProof, VerifiedProofSet,
};
