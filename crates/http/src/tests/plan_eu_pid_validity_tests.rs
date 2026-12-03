// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::{cap_validity, EuPidValidityError, EuPidValidityErrorReason};

#[test]
fn capped_pid_ends_strictly_before_attestation_status_maintenance() -> Result<(), EuPidValidityError>
{
    let short = cap_validity(1_000, 100_000, 87_400)?;
    assert_eq!(short.expires_at(), 87_399);
    assert_eq!(short.first_status_check_due(), None);

    let exact = cap_validity(1_000, 100_000, 87_401)?;
    assert_eq!(exact.expires_at(), 87_400);
    assert_eq!(exact.first_status_check_due(), Some(87_399));

    let long = cap_validity(1_000, 100_000, 87_402)?;
    assert_eq!(long.expires_at(), 87_401);
    assert_eq!(long.first_status_check_due(), Some(87_400));
    assert_eq!(long.maximum_status_check_interval_seconds(), Some(86_400));
    Ok(())
}

#[test]
fn rejects_exhausted_status_and_nonpositive_requested_periods() {
    assert_eq!(
        cap_validity(1_000, 2_000, 1_001)
            .err()
            .map(EuPidValidityError::reason),
        Some(EuPidValidityErrorReason::InsufficientStatusMaintenance)
    );
    assert_eq!(
        cap_validity(1_000, 1_000, 2_000)
            .err()
            .map(EuPidValidityError::reason),
        Some(EuPidValidityErrorReason::InvalidRequestedValidity)
    );
}
