// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validate signer-trust evidence while retaining its wiping ownership.

use super::{
    KeyAttestationStatusEvidence, KeyAttestationTemporalPolicy, KeyAttestationTrustPurpose,
};
use crate::error::{AttestationError, AttestationResult, AttestationStatus};
use crate::verify_key_attestation::ParsedKeyAttestation;
use zeroize::ZeroizeOnDrop;

const MAX_TRUST_EVIDENCE_IDENTIFIER_BYTES: usize = 512;

/// Provenance for a successful signature, signer-trust, and status decision.
/// Identifiers remain opaque so external trust profiles retain their semantics.
#[derive(ZeroizeOnDrop)]
pub struct KeyAttestationTrustEvidenceInput {
    /// Exact compact-JWS signing input authenticated by the verifier.
    /// Retaining these bytes prevents evidence substitution across JWTs.
    pub verified_signing_input: String,
    /// Authenticated key-attestation signer identity.
    pub signer_identity: String,
    /// Applied trust-policy revision.
    pub policy_version: String,
    /// Immutable trust-source snapshot identifier.
    pub source_snapshot: String,
    /// Selected trust-anchor evidence identifier.
    pub anchor: String,
    /// Unix time at which signer trust was evaluated.
    pub evaluated_at: i64,
    /// Last Unix time at which this trust decision may be consumed.
    pub valid_until: i64,
    /// Purpose for which signer trust was accepted.
    #[zeroize(skip)]
    pub purpose: KeyAttestationTrustPurpose,
    /// Evaluated status evidence for the attestation.
    #[zeroize(skip)]
    pub status: KeyAttestationStatusEvidence,
}

/// Validated provenance for a successful signature, signer-trust, and status decision.
#[derive(ZeroizeOnDrop)]
pub struct KeyAttestationTrustEvidence {
    input: KeyAttestationTrustEvidenceInput,
}

impl KeyAttestationTrustEvidence {
    /// Validates and accepts a complete trust-evidence input.
    pub(crate) fn new(input: KeyAttestationTrustEvidenceInput) -> AttestationResult<Self> {
        if input.verified_signing_input.is_empty() {
            return Err(AttestationError::new(
                AttestationStatus::InvalidTrustEvidence,
            ));
        }
        for identifier in [
            &input.signer_identity,
            &input.policy_version,
            &input.source_snapshot,
            &input.anchor,
        ] {
            validate_evidence_identifier(identifier)?;
        }
        let (attestation, key_storage) = input.status.evaluations();
        if [attestation, key_storage]
            .into_iter()
            .flatten()
            .any(|time| time <= 0)
        {
            return Err(AttestationError::new(
                AttestationStatus::InvalidTrustEvidence,
            ));
        }
        if input.evaluated_at <= 0 || input.valid_until < input.evaluated_at {
            return Err(AttestationError::new(
                AttestationStatus::InvalidTrustEvidence,
            ));
        }
        Ok(Self { input })
    }

    pub(crate) fn validate_for(
        &self,
        parsed: &ParsedKeyAttestation,
        temporal_policy: &KeyAttestationTemporalPolicy,
    ) -> AttestationResult<()> {
        if self.purpose() != KeyAttestationTrustPurpose::CredentialBinding
            || self.verified_signing_input() != parsed.signing_input()
        {
            return Err(AttestationError::new(
                AttestationStatus::InvalidTrustEvidence,
            ));
        }
        let current_time = temporal_policy.current_time();
        let skew = i64::try_from(temporal_policy.allowed_clock_skew_seconds())
            .map_err(|_| AttestationError::new(AttestationStatus::InvalidTrustEvidence))?;
        let latest_evaluation = current_time
            .checked_add(skew)
            .ok_or_else(|| AttestationError::new(AttestationStatus::InvalidTrustEvidence))?;
        let earliest_validity = current_time
            .checked_sub(skew)
            .ok_or_else(|| AttestationError::new(AttestationStatus::InvalidTrustEvidence))?;
        if self.evaluated_at() > latest_evaluation {
            return Err(AttestationError::new(
                AttestationStatus::TrustEvidenceFutureIssued,
            ));
        }
        if self.valid_until() < earliest_validity {
            return Err(AttestationError::new(AttestationStatus::TrustEvidenceStale));
        }
        // Each advertised reference needs evidence from the same verification
        // event. A generic status decision cannot substitute for TS3 key storage.
        let (attestation, key_storage) = self.status().evaluations();
        let (earliest, latest) = temporal_policy.status_evaluation_bounds()?;
        for (present, evaluated_at) in [
            (parsed.status().is_some(), attestation),
            (parsed.key_storage_status().is_some(), key_storage),
        ] {
            match (present, evaluated_at) {
                (false, None) => {}
                (true, Some(time)) if (earliest..=latest).contains(&time) => {}
                (true, _) => {
                    return Err(AttestationError::new(
                        AttestationStatus::StatusIndeterminate,
                    ));
                }
                (false, Some(_)) => {
                    return Err(AttestationError::new(
                        AttestationStatus::InvalidTrustEvidence,
                    ));
                }
            }
        }
        Ok(())
    }

    /// Returns the trusted signer identity.
    #[must_use]
    pub fn signer_identity(&self) -> &str {
        &self.input.signer_identity
    }
    /// Returns the exact JWS signing input covered by this trust decision.
    #[must_use]
    pub fn verified_signing_input(&self) -> &str {
        &self.input.verified_signing_input
    }
    /// Returns the applied policy version.
    #[must_use]
    pub fn policy_version(&self) -> &str {
        &self.input.policy_version
    }
    /// Returns the immutable trust-source snapshot identifier.
    #[must_use]
    pub fn source_snapshot(&self) -> &str {
        &self.input.source_snapshot
    }
    /// Returns the selected trust-anchor evidence identifier.
    #[must_use]
    pub fn anchor(&self) -> &str {
        &self.input.anchor
    }

    /// Returns the Unix time at which signer trust was evaluated.
    #[must_use]
    pub const fn evaluated_at(&self) -> i64 {
        self.input.evaluated_at
    }

    /// Returns the last Unix time at which this decision may be consumed.
    #[must_use]
    pub const fn valid_until(&self) -> i64 {
        self.input.valid_until
    }

    /// Returns the purpose for which trust was accepted.
    #[must_use]
    pub const fn purpose(&self) -> KeyAttestationTrustPurpose {
        self.input.purpose
    }

    /// Returns the evaluated status evidence.
    #[must_use]
    pub const fn status(&self) -> KeyAttestationStatusEvidence {
        self.input.status
    }
}

fn validate_evidence_identifier(value: &str) -> AttestationResult<()> {
    if value.is_empty()
        || value.len() > MAX_TRUST_EVIDENCE_IDENTIFIER_BYTES
        || value.chars().any(char::is_control)
    {
        return Err(AttestationError::new(
            AttestationStatus::InvalidTrustEvidence,
        ));
    }
    Ok(())
}
