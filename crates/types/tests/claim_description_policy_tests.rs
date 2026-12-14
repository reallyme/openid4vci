// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Effective claim requirements and ordering for OpenID4VCI Appendix B.

use std::cell::Cell;

use reallyme_openid4vci_types::{
    CredentialConfiguration, CredentialFormat, IssuerMetadata, OpenId4VciResult, Reason,
};
use serde_json::json;

fn configuration() -> CredentialConfiguration {
    CredentialConfiguration::new(CredentialFormat::SdJwtVc)
}

fn issuer() -> OpenId4VciResult<IssuerMetadata> {
    IssuerMetadata::builder(
        "https://issuer.example".to_owned(),
        "https://issuer.example/credential".to_owned(),
    )
    .credential_configuration("pid".to_owned(), configuration())
    .build()
}

#[test]
fn advertised_claims_resolve_missing_mandatory_as_false_in_display_order() -> OpenId4VciResult<()> {
    let mut config = configuration();
    config.credential_metadata = Some(json!({
        "claims": [
            {"path": ["family_name"], "display": [{"name": "Family name"}]},
            {"path": ["given_name"], "mandatory": true, "display": [{"name": "Given name"}]},
            {"path": ["birth_date"], "mandatory": false, "display": [{"name": "Date of birth"}]},
        ]
    }));
    let resolved = config.claim_descriptions()?;
    let descriptors = resolved
        .iter()
        .map(|claim| (claim.path(), claim.mandatory(), claim.display()))
        .collect::<Vec<_>>();
    let expected = [
        (
            json!(["family_name"]),
            false,
            json!([{"name": "Family name"}]),
        ),
        (json!(["given_name"]), true, json!([{"name": "Given name"}])),
        (
            json!(["birth_date"]),
            false,
            json!([{"name": "Date of birth"}]),
        ),
    ];
    assert_eq!(descriptors.len(), expected.len());
    for ((path, mandatory, display), (expected_path, required, expected_display)) in
        descriptors.into_iter().zip(&expected)
    {
        assert_eq!(Some(path), expected_path.as_array().map(Vec::as_slice));
        assert_eq!(mandatory, *required);
        assert_eq!(display, expected_display.as_array().map(Vec::as_slice));
    }
    Ok(())
}

#[test]
fn advertised_claim_projection_rejects_invalid_flags_and_conflicting_order_entries() {
    for claims in [
        json!([{"path": ["family_name"], "mandatory": null}]),
        json!([{"path": ["family_name"], "mandatory": "false"}]),
        json!([{"path": ["family_name"]}, {"path": ["family_name"]}]),
    ] {
        let mut config = configuration();
        config.credential_metadata = Some(json!({"claims": claims}));
        assert_eq!(
            config
                .claim_descriptions()
                .err()
                .map(|error| error.reason()),
            Some(Reason::InvalidJson)
        );
    }
}

#[test]
fn requested_claims_resolve_missing_mandatory_as_false() -> OpenId4VciResult<()> {
    let metadata = issuer()?;
    metadata.inspect_openid_credential_authorization_details(
        r#"[{"type":"openid_credential","credential_configuration_id":"pid",
            "claims":[{"path":["family_name"]},{"path":["given_name"],"mandatory":true},
                      {"path":["birth_date"],"mandatory":false}]}]"#,
        |details| {
            assert_eq!(details.len(), 1);
            let detail = &details[0];
            assert_eq!(detail.configuration_id(), "pid");
            let flags = detail
                .descriptions()
                .iter()
                .map(|claim| claim.mandatory())
                .collect::<Vec<_>>();
            assert_eq!(flags, [false, true, false]);
            Ok(())
        },
    )
}

#[test]
fn requested_claims_are_never_exposed_if_a_later_detail_is_invalid() -> OpenId4VciResult<()> {
    let metadata = issuer()?;
    let visited = Cell::new(false);
    for malformed in ["null", "0", "\"true\""] {
        let details = format!(
            r#"[{{"type":"openid_credential","credential_configuration_id":"pid",
                 "claims":[{{"path":["valid"]}}]}},
                {{"type":"openid_credential","credential_configuration_id":"pid",
                 "claims":[{{"path":["invalid"],"mandatory":{malformed}}}]}}]"#
        );
        assert_eq!(
            metadata
                .inspect_openid_credential_authorization_details(&details, |_| {
                    visited.set(true);
                    Ok(())
                })
                .err()
                .map(|error| error.reason()),
            Some(Reason::InvalidJson)
        );
        assert!(!visited.get());
    }
    Ok(())
}

#[test]
fn issuer_requires_each_advertised_mandatory_claim_before_issuance() {
    let mut config = configuration();
    config.credential_metadata = Some(json!({
        "claims":[{"path":["family_name"],"mandatory":true},{"path":["given_name"],"mandatory":true}]
    }));
    assert_eq!(config.validate_issued_claims(|_| Ok(true)), Ok(()));
}

#[test]
fn issuer_cannot_issue_when_a_mandatory_claim_is_missing() {
    let mut config = configuration();
    config.credential_metadata = Some(json!({
        "claims":[{"path":["given_name"],"mandatory":true},{"path":["family_name"],"mandatory":true}]
    }));
    assert_eq!(
        config
            .validate_issued_claims(|path| Ok(path == ["given_name"]))
            .err()
            .map(|error| error.reason()),
        Some(Reason::MissingRequiredField)
    );
}

#[test]
fn issuer_may_omit_optional_and_defaulted_claims() {
    let mut config = configuration();
    config.credential_metadata = Some(json!({
        "claims":[{"path":["given_name"]},{"path":["nickname"],"mandatory":false}]
    }));
    let mut avoided_lookups = true;
    let result = config.validate_issued_claims(|_| {
        avoided_lookups = false;
        Ok(false)
    });
    assert_eq!(result, Ok(()));
    assert!(avoided_lookups);
}

#[test]
fn omitting_optional_claims_does_not_bypass_other_issuer_requirements() {
    let mut config = configuration();
    config.credential_metadata = Some(json!({
        "claims":[{"path":["nickname"],"mandatory":false},{"path":["address","country"],"mandatory":true}]
    }));
    assert_eq!(
        config
            .validate_issued_claims(|path| Ok(path == ["nickname"]))
            .err()
            .map(|error| error.reason()),
        Some(Reason::MissingRequiredField)
    );
}
