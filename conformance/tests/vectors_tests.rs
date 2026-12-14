// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Executes the machine-readable conformance vectors against the implementation.

use openid4vci_conformance::{
    parse_vectors, run_vector, ConformanceError, ConformanceFixtureVersion, ConformanceResult,
    ConformanceTarget, ConformanceVector, ConformanceVectorSet, ExpectedResult, VectorOutcome,
};
use openid4vci_proto_codec::proto_to_json;
use openid4vci_types::CredentialOffer;

const FINAL_NEGATIVE_VECTORS: &str = include_str!("../../vectors/openid4vci-final-negative.json");
const TRUST_EVIDENCE_VECTORS: &str = include_str!("../../vectors/openid4vci-trust-evidence.json");

#[test]
fn final_negative_vectors_match_implementation_behavior() -> ConformanceResult<()> {
    let vectors = parse_vectors(FINAL_NEGATIVE_VECTORS)?;
    assert!(
        !vectors.cases.is_empty(),
        "expected at least one conformance vector"
    );

    for vector in &vectors.cases {
        let outcome = run_vector(vector)?;
        assert_eq!(
            outcome,
            VectorOutcome::Passed,
            "vector {} ({}) did not behave as expected: {outcome:?}",
            vector.id.as_str(),
            vector.spec_section.as_str()
        );
    }
    Ok(())
}

#[test]
fn trust_evidence_vectors_match_implementation_behavior() -> ConformanceResult<()> {
    let vectors = parse_vectors(TRUST_EVIDENCE_VECTORS)?;
    assert!(!vectors.cases.is_empty(), "expected trust-evidence vectors");

    for vector in &vectors.cases {
        let outcome = run_vector(vector)?;
        assert_eq!(
            outcome,
            VectorOutcome::Passed,
            "vector {} ({}) did not behave as expected: {outcome:?}",
            vector.id.as_str(),
            vector.spec_section.as_str()
        );
    }
    Ok(())
}

#[test]
fn unknown_target_fails_loudly() {
    let vector = ConformanceVector {
        id: "unknown".into(),
        spec_section: "n/a".into(),
        target: ConformanceTarget::Unspecified.into(),
        input: "{}".into(),
        expected: ExpectedResult::Reject.into(),
    };
    assert_eq!(run_vector(&vector), Err(ConformanceError::UnknownTarget));
}

#[test]
fn accept_expectation_is_enforced() -> ConformanceResult<()> {
    let input = CredentialOffer {
        credential_issuer: "https://issuer.example".to_owned(),
        credential_configuration_ids: vec!["pid".to_owned()],
        grants: None,
    }
    .to_json()
    .map_err(|_| ConformanceError::InvalidHarnessConfiguration)?;
    let vector = ConformanceVector {
        id: "accept-credential-offer".into(),
        spec_section: "OpenID4VCI 4.1.1".into(),
        target: ConformanceTarget::CredentialOffer.into(),
        input: input.into(),
        expected: ExpectedResult::Accept.into(),
    };
    assert_eq!(run_vector(&vector)?, VectorOutcome::Passed);
    Ok(())
}

#[test]
fn vector_catalog_rejects_invalid_contract_metadata() -> ConformanceResult<()> {
    let mut catalog = parse_vectors(FINAL_NEGATIVE_VECTORS)?;
    let json = |suite: &ConformanceVectorSet| {
        proto_to_json(suite).map_err(|_| ConformanceError::InvalidHarnessConfiguration)
    };
    assert_eq!(parse_vectors(&json(&catalog)?)?, catalog);

    catalog.contract_version = ConformanceFixtureVersion::Unspecified.into();
    assert_eq!(
        parse_vectors(&json(&catalog)?),
        Err(ConformanceError::InvalidFixtureContract)
    );
    catalog.contract_version = ConformanceFixtureVersion::V1.into();

    let first = catalog
        .cases
        .get_mut(0)
        .ok_or(ConformanceError::InvalidHarnessConfiguration)?;
    first.expected = ExpectedResult::Unspecified.into();
    assert_eq!(
        parse_vectors(&json(&catalog)?),
        Err(ConformanceError::InvalidFixtureContract)
    );
    let first = catalog
        .cases
        .get_mut(0)
        .ok_or(ConformanceError::InvalidHarnessConfiguration)?;
    first.expected = ExpectedResult::Accept.into();
    let duplicate = first.clone();
    catalog.cases.push(duplicate);
    assert_eq!(
        parse_vectors(&json(&catalog)?),
        Err(ConformanceError::InvalidFixtureContract)
    );
    Ok(())
}
