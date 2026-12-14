// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Binds EU PID validity to authenticated WIA and KA revocation maintenance.

use openid4vci_issuer::VerifiedProofSet;
use reallyme_openid_oauth::VerifiedAttestationClientAuthentication;

const MAX_REVOCATION_CHECK_INTERVAL_SECONDS: i64 = 24 * 60 * 60;

/// Stable reasons an issuer cannot establish an EU PID validity period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EuPidValidityErrorReason {
    /// The issuance did not establish both WIA and KA status commitments.
    MissingVerifiedStatus,
    /// An authenticated commitment cannot cover any future PID validity.
    InsufficientStatusMaintenance,
    /// The requested period or issuance time is invalid.
    InvalidRequestedValidity,
}

/// The issuer cannot sign a PID with the requested evidence or validity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("could not establish EU PID validity")]
pub struct EuPidValidityError(EuPidValidityErrorReason);

impl EuPidValidityError {
    /// Returns the reason without exposing status identifiers.
    #[must_use]
    pub const fn reason(self) -> EuPidValidityErrorReason {
        self.0
    }
}

/// PID expiry and the first deadline for a recurring status check, if required.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EuPidValidity {
    expires_at: i64,
    first_status_check_due: Option<i64>,
}

impl EuPidValidity {
    /// Returns the latest valid expiry to encode in the signed PID.
    #[must_use]
    pub const fn expires_at(self) -> i64 {
        self.expires_at
    }

    /// Returns the first deadline to check both WIA and all applicable KA references.
    #[must_use]
    pub const fn first_status_check_due(self) -> Option<i64> {
        self.first_status_check_due
    }

    /// Returns the maximum interval between checks until the PID expires.
    #[must_use]
    pub const fn maximum_status_check_interval_seconds(self) -> Option<i64> {
        match self.first_status_check_due {
            Some(_) => Some(MAX_REVOCATION_CHECK_INTERVAL_SECONDS),
            None => None,
        }
    }
}

/// Plans PID validity from the authenticated WIA bound to the issuance authorization
/// and the KA receipts covering the exact credential-binding keys.
///
/// For long-lived credentials, the issuer must durably bind the WIA and all relevant
/// KA references to the PID and register the rechecks before releasing the credential.
/// `issued_at` is the trusted current Unix time and start of technical validity.
pub fn plan_eu_pid_validity(
    client_authentication: &VerifiedAttestationClientAuthentication,
    proofs: &VerifiedProofSet,
    issued_at: i64,
    requested_expires_at: i64,
) -> Result<EuPidValidity, EuPidValidityError> {
    let missing = EuPidValidityError(EuPidValidityErrorReason::MissingVerifiedStatus);
    let wia_deadline = client_authentication
        .client_instance_status()
        .ok_or(missing)?
        .expires_at();
    if !proofs.includes_key_attestation() || proofs.key_attestations().is_empty() {
        return Err(missing);
    }
    let status_deadline =
        proofs
            .key_attestations()
            .iter()
            .try_fold(wia_deadline, |earliest, attestation| {
                attestation
                    .key_storage_status()
                    .map(|status| earliest.min(status.expires_at()))
                    .ok_or(missing)
            })?;
    cap_validity(issued_at, requested_expires_at, status_deadline)
}

fn cap_validity(
    issued_at: i64,
    requested_expires_at: i64,
    status_deadline: i64,
) -> Result<EuPidValidity, EuPidValidityError> {
    let invalid = EuPidValidityError(EuPidValidityErrorReason::InvalidRequestedValidity);
    let insufficient = EuPidValidityError(EuPidValidityErrorReason::InsufficientStatusMaintenance);
    if issued_at <= 0 || requested_expires_at <= issued_at {
        return Err(invalid);
    }
    // The PID must become invalid before the status maintenance obligation ends.
    let latest = status_deadline.checked_sub(1).ok_or(insufficient)?;
    let expires_at = requested_expires_at.min(latest);
    let lifetime = expires_at.checked_sub(issued_at).ok_or(insufficient)?;
    if lifetime <= 0 {
        return Err(insufficient);
    }
    let first_status_check_due = if lifetime >= MAX_REVOCATION_CHECK_INTERVAL_SECONDS {
        // The short-lived exception covers strictly less than 24 hours.
        let last_valid_second = expires_at.checked_sub(1).ok_or(insufficient)?;
        Some(
            issued_at
                .checked_add(MAX_REVOCATION_CHECK_INTERVAL_SECONDS)
                .ok_or(invalid)?
                .min(last_valid_second),
        )
    } else {
        None
    };
    Ok(EuPidValidity {
        expires_at,
        first_status_check_due,
    })
}

#[cfg(test)]
#[path = "tests/plan_eu_pid_validity_tests.rs"]
mod tests;
