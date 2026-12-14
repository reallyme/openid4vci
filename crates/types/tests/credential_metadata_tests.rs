// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! OpenID4VCI 1.0 issuer metadata claim and display validation.

use reallyme_openid4vci_types::{
    CredentialConfiguration, CredentialFormat, IssuerMetadata, OpenId4VciResult, Reason,
};
use serde_json::{json, Value};

const CONFIGURATION_ID: &str = "example";

#[test]
fn issuer_metadata_accepts_absent_claim_and_display_lists() -> OpenId4VciResult<()> {
    let absent = parse_issuer_metadata(json!({"format": "dc+sd-jwt"}))?;
    assert_eq!(
        absent.credential_configurations_supported[CONFIGURATION_ID].credential_metadata,
        None
    );

    let extensions = json!({"profile_extension": {"settings": ["preserved"]}});
    let configuration = parse_issuer_metadata(json!({
        "format": "dc+sd-jwt",
        "credential_metadata": extensions,
    }))?;
    assert_eq!(
        configuration.credential_configurations_supported[CONFIGURATION_ID].credential_metadata,
        Some(extensions)
    );
    Ok(())
}

#[test]
fn issuer_metadata_rejects_present_null_and_malformed_metadata_objects() {
    for malformed in [Value::Null, json!([]), json!(true), json!("value")] {
        assert_eq!(
            parse_issuer_metadata(json!({
                "format": "dc+sd-jwt",
                "credential_metadata": malformed,
            }))
            .err()
            .map(|error| error.reason()),
            Some(Reason::InvalidJson)
        );
    }
}

#[test]
fn issuer_metadata_preserves_configuration_metadata_and_claim_order() -> OpenId4VciResult<()> {
    let description = json!({
        "display": [{"name": "Sample Credential", "locale": "en-GB"}],
        "claims": [
            {"path": ["zeta"], "mandatory": true},
            {"path": ["alpha"], "display": [{"name": "Alpha"}]},
            {"path": ["list", null, "field"], "mandatory": false},
        ],
        "profile_extension": {"settings": ["preserved"]},
    });
    let metadata = parse_issuer_metadata(json!({
        "format": "dc+sd-jwt",
        "credential_metadata": description,
    }))?;
    let from_wire = IssuerMetadata::parse_json(&metadata.to_json()?)?;
    assert_eq!(
        from_wire.credential_configurations_supported[CONFIGURATION_ID].credential_metadata,
        Some(description)
    );
    Ok(())
}

#[test]
fn issuer_metadata_does_not_promote_misplaced_claim_descriptions() -> OpenId4VciResult<()> {
    let metadata = IssuerMetadata::parse_json(
        r#"{
            "credential_issuer": "https://issuer.example",
            "credential_endpoint": "https://issuer.example/credential",
            "credential_metadata": {"claims": [{"path": ["misplaced"]}]},
            "credential_configurations_supported": {
                "example": {"format": "dc+sd-jwt", "claims": [{"path": ["misplaced"]}]}
            }
        }"#,
    )?;
    assert_eq!(
        metadata.credential_configurations_supported[CONFIGURATION_ID].credential_metadata,
        None
    );
    Ok(())
}

#[test]
fn issuer_metadata_requires_nonempty_claim_and_display_arrays_when_present() {
    for property in ["claims", "display"] {
        let mut metadata = json!({});
        for malformed in [Value::Null, json!({}), json!("value")] {
            metadata[property] = malformed;
            assert_rejected(metadata.clone(), Reason::InvalidJson);
        }
        metadata[property] = json!([]);
        assert_rejected(metadata, Reason::MissingRequiredField);
    }
}

#[test]
fn issuer_metadata_requires_claim_objects_with_a_nonempty_typed_path() {
    for (claim, expected) in [
        (json!(false), Reason::InvalidJson),
        (json!({"mandatory": true}), Reason::MissingRequiredField),
        (json!({"path": []}), Reason::MissingRequiredField),
        (json!({"path": null}), Reason::InvalidJson),
        (json!({"path": "field"}), Reason::InvalidJson),
        (json!({"path": [0]}), Reason::InvalidJson),
        (json!({"path": ["field", -1]}), Reason::InvalidJson),
        (json!({"path": ["field", 1.5]}), Reason::InvalidJson),
        (json!({"path": ["field", true]}), Reason::InvalidJson),
        (json!({"path": ["field", ["nested"]]}), Reason::InvalidJson),
    ] {
        assert_rejected(json!({"claims": [claim]}), expected);
    }
}

#[test]
fn issuer_metadata_claims_allow_boolean_mandatory_and_omission() -> OpenId4VciResult<()> {
    let claims = json!({
        "claims": [
            {"path": ["first"], "mandatory": false},
            {"path": ["second"], "mandatory": true},
            {"path": ["third"]},
        ]
    });
    let configuration = configuration(claims.clone());
    configuration.validate()?;
    assert_eq!(configuration.credential_metadata, Some(claims));
    Ok(())
}

#[test]
fn issuer_metadata_claims_reject_non_boolean_mandatory() {
    for invalid in [Value::Null, json!("false"), json!(0), json!({})] {
        assert_rejected(
            json!({"claims": [{"path": ["field"], "mandatory": invalid}]}),
            Reason::InvalidJson,
        );
    }
}

#[test]
fn issuer_metadata_claim_display_accepts_optional_name_and_locale() -> OpenId4VciResult<()> {
    configuration(json!({
        "claims": [{"path": ["field"], "display": [
            {"name": "Field"},
            {"locale": "x-sample"},
            {"name": "Champ", "locale": "fr"},
            {"name": "Field", "locale": "en-GB", "profile_extension": true}
        ]}]
    }))
    .validate()
}

#[test]
fn issuer_metadata_claim_display_rejects_invalid_items_and_empty_array() {
    for (display, expected) in [
        (json!([]), Reason::MissingRequiredField),
        (Value::Null, Reason::InvalidJson),
        (json!({}), Reason::InvalidJson),
        (json!([null]), Reason::InvalidJson),
        (json!([{"name": 42}]), Reason::InvalidJson),
        (json!([{"name": null}]), Reason::InvalidJson),
        (json!([{"locale": 42}]), Reason::InvalidJson),
        (json!([{"locale": null}]), Reason::InvalidJson),
        (json!([{"locale": "en_GB"}]), Reason::InvalidJson),
        (json!([{"locale": "x"}]), Reason::InvalidJson),
        (json!([{"locale": "x-synthetic"}]), Reason::InvalidJson),
    ] {
        assert_rejected(
            json!({"claims": [{"path": ["field"], "display": display}]}),
            expected,
        );
    }
}

#[test]
fn issuer_metadata_display_rejects_case_insensitive_duplicate_languages_per_claim() {
    assert_rejected(
        json!({
            "claims": [
                {"path": ["example"], "display": [{"locale": "en-GB"}, {"locale": "EN-gb"}]}
            ]
        }),
        Reason::InvalidJson,
    );
    assert_rejected(
        json!({
            "display": [
                {"name": "Credential", "locale": "en-GB"},
                {"name": "Credential", "locale": "EN-gb"}
            ]
        }),
        Reason::InvalidJson,
    );
}

#[test]
fn issuer_metadata_credential_display_requires_name() {
    assert_rejected(
        json!({"display": [{"locale": "en-GB"}]}),
        Reason::MissingRequiredField,
    );
}

#[test]
fn issuer_metadata_allows_disjoint_and_nested_claim_paths() -> OpenId4VciResult<()> {
    configuration(json!({
        "claims": [
            {"path": ["contacts", null, "name"]},
            {"path": ["contacts", null, "country"]},
            {"path": ["preferences"]},
            {"path": ["preferences", "language"]},
            {"path": ["roles", 0, "code"]},
            {"path": ["roles", 1, "code"]},
        ]
    }))
    .validate()
}

#[test]
fn issuer_metadata_rejects_repeated_claim_paths_even_when_description_differs() {
    assert_rejected(
        json!({"claims": [
            {"path": ["claim"], "mandatory": true},
            {"path": ["claim"], "mandatory": false}
        ]}),
        Reason::InvalidJson,
    );
}

#[test]
fn issuer_metadata_rejects_wildcard_and_specific_index_in_either_order() {
    assert_conflict_in_either_order(
        json!(["items", null, "first"]),
        json!(["items", 1, "other"]),
    );
}

#[test]
fn issuer_metadata_rejects_object_and_array_at_same_path_in_either_order() {
    assert_conflict_in_either_order(json!(["field", "member"]), json!(["field", 0]));
    assert_conflict_in_either_order(json!(["field", "member"]), json!(["field", null]));
}

#[test]
fn issuer_metadata_mdoc_paths_allow_string_and_integer_map_keys() -> OpenId4VciResult<()> {
    let mut configuration = CredentialConfiguration::new(CredentialFormat::MsoMdoc);
    configuration.credential_metadata = Some(json!({
        "claims": [
            {"path": ["namespace", "data_element", -1]},
            {"path": ["namespace", "data_element", 1]},
            {"path": ["namespace", "data_element", "member"]},
        ],
    }));
    configuration.validate()
}

#[test]
fn issuer_metadata_mdoc_paths_require_namespace_and_data_element_strings() {
    for path in [
        json!(["namespace"]),
        json!(["namespace", 0]),
        json!([null, "element"]),
    ] {
        let mut configuration = CredentialConfiguration::new(CredentialFormat::MsoMdoc);
        configuration.credential_metadata = Some(json!({"claims": [{"path": path}]}));
        assert_eq!(
            configuration.validate().err().map(|error| error.reason()),
            Some(Reason::InvalidJson)
        );
    }
}

#[test]
fn issuer_metadata_bounds_flat_claim_path_length() {
    let path = Value::Array(vec![json!("segment"); 65]);
    assert_rejected(json!({"claims": [{"path": path}]}), Reason::PayloadTooLarge);
}

fn configuration(metadata: Value) -> CredentialConfiguration {
    let mut configuration = CredentialConfiguration::new(CredentialFormat::SdJwtVc);
    configuration.credential_metadata = Some(metadata);
    configuration
}

fn parse_issuer_metadata(configuration: Value) -> OpenId4VciResult<IssuerMetadata> {
    IssuerMetadata::parse_json(
        &json!({
            "credential_issuer": "https://issuer.example",
            "credential_endpoint": "https://issuer.example/credential",
            "credential_configurations_supported": {CONFIGURATION_ID: configuration},
        })
        .to_string(),
    )
}

fn assert_rejected(metadata: Value, expected: Reason) {
    assert_eq!(
        configuration(metadata)
            .validate()
            .err()
            .map(|error| error.reason()),
        Some(expected)
    );
}

fn assert_conflict_in_either_order(first_path: Value, second_path: Value) {
    for (first, second) in [
        (first_path.clone(), second_path.clone()),
        (second_path, first_path),
    ] {
        assert_rejected(
            json!({"claims": [{"path": first}, {"path": second}]}),
            Reason::InvalidJson,
        );
    }
}
