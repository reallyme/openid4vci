// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verified receipt provenance and typed trust outcome tests.

use openid4vci_attestation::{
    verify_key_attestation, AttestationError, AttestationResult, AttestationStatus,
    KeyAttestationJwt, KeyAttestationStatusEvidence, KeyAttestationTemporalPolicy,
    KeyAttestationTrustEvidenceInput, KeyAttestationTrustPurpose, KeyAttestationTrustVerifier,
    ParsedKeyAttestation,
};

use super::{
    accepted_trust_evidence, context, key_attestation_jwt, AcceptingTrustVerifier,
    KeyAttestationTestError,
};

#[test]
fn verified_receipt_retains_the_time_policy_used_to_admit_the_attestation(
) -> Result<(), KeyAttestationTestError> {
    let mut validation = context(false)?;
    validation.temporal_policy = KeyAttestationTemporalPolicy::new(1_700_000_015, 75, 25, true)
        .map_err(|_| KeyAttestationTestError::Attestation)?;
    let jwt = key_attestation_jwt(None, "key-attestation+jwt")?;
    let verified = verify_key_attestation(&jwt, &validation, &AcceptingTrustVerifier)
        .map_err(|_| KeyAttestationTestError::Attestation)?;

    assert_eq!(verified.issued_at(), 1_699_999_999);
    assert_eq!(verified.expires_at(), Some(1_700_000_100));
    assert_eq!(verified.temporal_policy().current_time(), 1_700_000_015);
    assert_eq!(verified.temporal_policy().max_age_seconds(), 75);
    assert_eq!(verified.temporal_policy().allowed_clock_skew_seconds(), 25);
    assert!(verified.temporal_policy().expiration_required());
    Ok(())
}

#[test]
fn trust_rejection_and_indeterminate_status_have_distinct_errors(
) -> Result<(), KeyAttestationTestError> {
    struct TrustOutcome(AttestationStatus);
    impl KeyAttestationTrustVerifier for TrustOutcome {
        fn verify_key_attestation(
            &self,
            _jwt: &KeyAttestationJwt,
            parsed: &ParsedKeyAttestation,
        ) -> AttestationResult<KeyAttestationTrustEvidenceInput> {
            if self.0 == AttestationStatus::TrustRejected {
                return Err(AttestationError::new(self.0));
            }
            let mut input = accepted_trust_evidence(parsed)?;
            input.status = KeyAttestationStatusEvidence::NotPresent;
            Ok(input)
        }
    }

    let jwt = key_attestation_jwt(Some("nonce-1"), "key-attestation+jwt")?;
    let validation = context(true)?;
    let verified = verify_key_attestation(&jwt, &validation, &AcceptingTrustVerifier)
        .map_err(|_| KeyAttestationTestError::Attestation)?;
    assert_eq!(
        verified.trust_evidence().purpose(),
        KeyAttestationTrustPurpose::CredentialBinding
    );
    for expected in [
        AttestationStatus::TrustRejected,
        AttestationStatus::StatusIndeterminate,
    ] {
        let result = verify_key_attestation(&jwt, &validation, &TrustOutcome(expected));
        assert_eq!(result.err().map(|error| error.status()), Some(expected));
    }
    Ok(())
}
