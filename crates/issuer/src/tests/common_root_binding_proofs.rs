// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded checks for the common-root issuer and response encoder decisions.

use core::mem::ManuallyDrop;

use reallyme_zk_api::circuits::ZkCredentialHashAlgorithm;

use super::{
    require_common_root_profile, require_matching_common_root_request_fields,
    select_common_root_hash, CommonRootRequestFields, DIGEST_BYTES, LINEAGE_CLAIM_DIGEST_BYTES,
    LINEAGE_TAG_COMMITMENT_BYTES, P256_SEC1_UNCOMPRESSED_BYTES, SSI_COMMON_ROOT_PROFILE,
    SSI_POSEIDON2_HASH_ALGORITHM, SSI_SHA256_HASH_ALGORITHM, WALLET_OPENING_COMMITMENT_BYTES,
};
use crate::IssuerStatus;

#[kani::proof]
#[kani::unwind(28)]
fn issuance_requires_the_common_root_profile_and_claimset() {
    let [profile_matches, claimset_matches] = kani::any::<[bool; 2]>();
    let identifier = |matches| {
        if matches {
            SSI_COMMON_ROOT_PROFILE
        } else {
            "reallyme.zk.common-root.v2"
        }
    };
    let result =
        require_common_root_profile(identifier(profile_matches), identifier(claimset_matches));

    assert_eq!(
        result.err().map(|error| error.status()),
        (!(profile_matches && claimset_matches)).then_some(IssuerStatus::EncodingFailed)
    );
}

#[kani::proof]
#[kani::unwind(17)]
fn common_root_hash_selects_the_exact_supported_suite() {
    let (algorithm, expected) = match kani::any::<[bool; 2]>() {
        [false, false] => (
            SSI_SHA256_HASH_ALGORITHM,
            Some(ZkCredentialHashAlgorithm::Sha256),
        ),
        [false, true] => (
            SSI_POSEIDON2_HASH_ALGORITHM,
            Some(ZkCredentialHashAlgorithm::Poseidon2),
        ),
        [true, false] => ("sha-257", None),
        [true, true] => ("poseidon2-bn255", None),
    };

    let result = select_common_root_hash(algorithm);
    if let Some(expected) = expected {
        assert_eq!(result.ok(), Some(expected));
    } else {
        assert_eq!(
            result.err().map(|error| error.status()),
            Some(IssuerStatus::EncodingFailed)
        );
    }
}

#[kani::proof]
#[kani::unwind(67)]
fn response_requires_every_normalized_issuance_intent_field_to_match() {
    let field: u8 = kani::any();
    kani::assume(field <= 5);
    // These fixed-size fixtures represent values after decoding and key
    // normalization. Backing-memory cleanup is outside this comparison.
    let issued = ManuallyDrop::new(request_fields());
    let mut requested = ManuallyDrop::new(request_fields());
    match field {
        1 => replace_byte(&mut requested.claims_root),
        2 => replace_byte(&mut requested.verified_holder_public_key),
        3 => replace_byte(&mut requested.lineage_tag_commitment),
        4 => replace_byte(&mut requested.wallet_opening_commitment),
        5 => replace_byte(&mut requested.opaque_lineage_claim_digest),
        _ => {}
    }

    let result = require_matching_common_root_request_fields(&requested, &issued);
    assert_eq!(
        result.err().map(|error| error.status()),
        (field != 0).then_some(IssuerStatus::EncodingFailed)
    );
}

fn replace_byte(field: &mut [u8]) {
    let position = usize::from(kani::any::<u8>());
    kani::assume(position < field.len());
    field[position] ^= 1;
}

fn request_fields() -> CommonRootRequestFields {
    CommonRootRequestFields {
        claims_root: [0x11; DIGEST_BYTES],
        verified_holder_public_key: [0x22; P256_SEC1_UNCOMPRESSED_BYTES],
        lineage_tag_commitment: [0x33; LINEAGE_TAG_COMMITMENT_BYTES],
        wallet_opening_commitment: [0x44; WALLET_OPENING_COMMITMENT_BYTES],
        opaque_lineage_claim_digest: [0x55; LINEAGE_CLAIM_DIGEST_BYTES],
    }
}
