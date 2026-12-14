// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! EUDI key-storage revocation maintenance is checked independently of JWT expiry.

use openid4vci_attestation::{
    parse_key_attestation, verify_key_attestation, AttestationResult, AttestationStatus,
    KeyAttestationJwt, KeyAttestationStatusEvidence, KeyAttestationTrustEvidenceInput,
    KeyAttestationTrustVerifier, ParsedKeyAttestation,
};
use serde_json::{json, Value};

use super::{
    accepted_trust_evidence, context, jwt_with_header_and_claims, valid_key,
    AcceptingTrustVerifier, KeyAttestationTestError,
};

#[test]
fn ts3_status_uses_its_own_deadline_and_trust_evaluation() -> Result<(), KeyAttestationTestError> {
    let now = 1_700_000_000_i64;
    let status = json!({"status_list": {"idx": 7, "uri": "https://status.example/list"}});
    let claims = json!({
        "iat": now,
        "exp": 1_700_000_100_i64,
        "attested_keys": [valid_key()],
        "status": {"status_list": {"idx": 8}},
        "key_storage_status": {"exp": 1_700_002_000_i64, "status": status}
    });
    let header = json!({"typ": "key-attestation+jwt", "alg": "ES256"});
    let jwt = jwt_with_header_and_claims(header.clone(), claims.clone())?;
    let verified = verify_key_attestation(&jwt, &context(false)?, &AcceptingTrustVerifier)
        .map_err(|_| KeyAttestationTestError::Attestation)?;
    let storage = verified
        .key_storage_status()
        .ok_or(KeyAttestationTestError::Attestation)?;
    assert_eq!(storage.expires_at(), 1_700_002_000);
    assert_eq!(storage.reference().as_json(), &status);
    assert_eq!(verified.expires_at(), Some(1_700_000_100));

    struct GenericStatusOnly;
    impl KeyAttestationTrustVerifier for GenericStatusOnly {
        fn verify_key_attestation(
            &self,
            _jwt: &KeyAttestationJwt,
            parsed: &ParsedKeyAttestation,
        ) -> AttestationResult<KeyAttestationTrustEvidenceInput> {
            let mut evidence = accepted_trust_evidence(parsed)?;
            evidence.status = KeyAttestationStatusEvidence::Valid {
                evaluated_at: 1_700_000_000,
            };
            Ok(evidence)
        }
    }
    assert_eq!(
        verify_key_attestation(&jwt, &context(false)?, &GenericStatusOnly)
            .err()
            .map(|error| error.status()),
        Some(AttestationStatus::StatusIndeterminate)
    );

    for invalid in [
        Value::Null,
        json!({"exp": now, "status": status}),
        json!({"exp": 1_700_002_000_i64, "status": {"status_list": {"idx": -1, "uri": "https://status.example/list"}}}),
        json!({"exp": 1_700_002_000_i64, "status": {"status_list": {"idx": 7, "uri": "http://status.example/list"}}}),
    ] {
        let mut malformed = claims.clone();
        malformed["key_storage_status"] = invalid;
        let jwt = jwt_with_header_and_claims(header.clone(), malformed)?;
        assert_eq!(
            parse_key_attestation(&jwt, &context(false)?)
                .err()
                .map(|error| error.status()),
            Some(AttestationStatus::InvalidClaims)
        );
    }
    Ok(())
}
