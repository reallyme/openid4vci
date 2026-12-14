// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Checks the clock arithmetic used by nonce issuance, admission, and pruning.

use super::{nonce_expiry, nonce_is_live, MAX_NONCE_TTL_SECONDS};
use crate::IssuerStatus;

#[kani::proof]
fn nonce_issuance_requires_a_positive_bounded_ttl_and_representable_expiry() {
    let now: u64 = kani::any();
    let ttl: u64 = kani::any();
    let mathematical_expiry = u128::from(now) + u128::from(ttl);
    let valid =
        (1..=MAX_NONCE_TTL_SECONDS).contains(&ttl) && mathematical_expiry <= u128::from(u64::MAX);
    let result = nonce_expiry(now, ttl);

    if valid {
        assert_eq!(result.map(u128::from).ok(), Some(mathematical_expiry));
    } else {
        assert_eq!(
            result.err().map(|error| error.status()),
            Some(IssuerStatus::InvalidRequest)
        );
    }
}

#[kani::proof]
fn nonce_admission_and_pruning_share_the_exact_expiry_boundary() {
    let now: u64 = kani::any();
    let expiry: u64 = kani::any();
    let positive_remaining_lifetime = expiry.checked_sub(now).is_some_and(|time| time != 0);

    assert_eq!(nonce_is_live(expiry, now), positive_remaining_lifetime);
}
