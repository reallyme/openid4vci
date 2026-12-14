// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! OIDF certification contract and pre-submission gate assertions.

use openid4vci_proto::generated::proto::reallyme::openid4vci::v1::{
    OidfCertificationModuleInventory, OidfCertificationProfileMatrix, OidfReviewedSuiteContract,
};

#[test]
fn suite_contract_pins_current_published_plan_inventory() -> Result<(), serde_json::Error> {
    let contract = serde_json::from_str::<OidfReviewedSuiteContract>(include_str!(
        "../../oidf/suite-contract.json"
    ))?;
    let discovery = include_str!("../../../scripts/conformance/discover_oidf_openid4vci.py");
    let plan_ids = contract
        .plans
        .iter()
        .map(|plan| plan.plan_id.as_str())
        .collect::<Vec<_>>();

    assert_eq!(contract.schema_version, 1);
    assert_eq!(
        contract.commit.as_str(),
        "246b2c14b8562012b02d0ac462d667fe49e1a937"
    );
    assert_eq!(plan_ids.len(), 4);
    assert!(plan_ids.contains(&"oid4vci-1_0-issuer-haip-test-plan"));
    assert!(plan_ids.contains(&"oid4vci-1_0-issuer-test-plan"));
    assert!(plan_ids.contains(&"oid4vci-1_0-wallet-haip-test-plan"));
    assert!(plan_ids.contains(&"oid4vci-1_0-wallet-test-plan"));
    assert!(discovery.contains("PLAN_ANNOTATION_PATTERN"));
    assert!(discovery.contains("MODULE_ANNOTATION_PATTERN"));
    assert!(discovery.contains("validate_contract"));
    Ok(())
}

#[test]
fn matrix_covers_all_haip_vci_profiles() -> Result<(), serde_json::Error> {
    let matrix = serde_json::from_str::<OidfCertificationProfileMatrix>(include_str!(
        "../../oidf/profile-matrix.json"
    ))?;

    let issuer_profiles = matrix
        .profiles
        .iter()
        .filter(|profile| profile.entity_under_test.as_str() == "credential_issuer")
        .collect::<Vec<_>>();
    let wallet_profiles = matrix
        .profiles
        .iter()
        .filter(|profile| profile.entity_under_test.as_str() == "wallet")
        .collect::<Vec<_>>();
    let profile_ids = matrix
        .profiles
        .iter()
        .map(|profile| profile.profile_id.as_str())
        .collect::<Vec<_>>();

    assert_eq!(matrix.schema_version, 2);
    assert_eq!(matrix.profiles.len(), 10);
    assert!(matrix.profiles.iter().all(|profile| {
        profile.plan_expression.contains("haip-test-plan")
            && profile
                .profile_name
                .starts_with("OID4VCI-1.0-FINAL+HAIP-1.0-FINAL")
    }));
    assert_eq!(issuer_profiles.len(), 4);
    assert!(issuer_profiles
        .iter()
        .all(|profile| profile.expected_module_count == 63));
    assert!(profile_ids.contains(&"issuer-sd-jwt-vc-wallet-initiated"));
    assert!(profile_ids.contains(&"issuer-sd-jwt-vc-issuer-initiated"));
    assert!(profile_ids.contains(&"issuer-mdoc-wallet-initiated"));
    assert!(profile_ids.contains(&"issuer-mdoc-issuer-initiated"));

    assert_eq!(wallet_profiles.len(), 6);
    assert!(wallet_profiles
        .iter()
        .all(|profile| profile.expected_module_count == 23));
    assert!(profile_ids.contains(&"wallet-sd-jwt-vc-wallet-initiated"));
    assert!(profile_ids.contains(&"wallet-sd-jwt-vc-issuer-initiated-by-value"));
    assert!(profile_ids.contains(&"wallet-sd-jwt-vc-issuer-initiated-by-reference"));
    assert!(profile_ids.contains(&"wallet-mdoc-wallet-initiated"));
    assert!(profile_ids.contains(&"wallet-mdoc-issuer-initiated-by-value"));
    assert!(profile_ids.contains(&"wallet-mdoc-issuer-initiated-by-reference"));
    assert_eq!(matrix.credential_format_scope.len(), 2);
    Ok(())
}

#[test]
fn certification_inventory_pins_complete_module_variants() -> Result<(), serde_json::Error> {
    let inventory = serde_json::from_str::<OidfCertificationModuleInventory>(include_str!(
        "../../oidf/certification-module-inventory.json"
    ))?;
    assert_eq!(
        inventory.suite_commit.as_str(),
        "246b2c14b8562012b02d0ac462d667fe49e1a937"
    );
    assert_eq!(inventory.suite_version.as_str(), "5.3.5");
    assert_eq!(inventory.plans.len(), 2);

    let issuer = inventory
        .plans
        .iter()
        .find(|plan| plan.plan_id.as_str() == "oid4vci-1_0-issuer-haip-test-plan");
    let wallet = inventory
        .plans
        .iter()
        .find(|plan| plan.plan_id.as_str() == "oid4vci-1_0-wallet-haip-test-plan");

    assert_eq!(issuer.map(|plan| plan.module_ids.len()), Some(61));
    assert_eq!(wallet.map(|plan| plan.module_ids.len()), Some(15));
    assert_eq!(
        issuer.map(|plan| plan.module_variant_sha256.as_str()),
        Some("7528eef2134b09ad067b6ab81bdee3e292f0c5b3641db7d0f70fa4a6bb1d1889")
    );
    assert_eq!(
        wallet.map(|plan| plan.module_variant_sha256.as_str()),
        Some("e685f65743f6b698301c5d56c224db953cc45b0816638f3738ccadcbca73d163")
    );
    assert_eq!(
        issuer.and_then(|plan| plan.default_plan_variant.grant_management.as_deref()),
        Some("disabled")
    );
    assert_eq!(
        wallet.and_then(|plan| plan
            .default_plan_variant
            .vci_credential_offer_variant
            .as_deref()),
        None
    );
    assert!(wallet.is_some_and(|plan| plan
        .plan_variant_keys
        .iter()
        .any(|key| key.as_str() == "vci_credential_offer_variant")));
    Ok(())
}

#[test]
fn certification_gate_forbids_expected_skips() {
    let runner = include_str!("../../../scripts/conformance/run_oidf_oid4vci_issuer.sh");
    let verifier = include_str!("../../../scripts/conformance/assert_oidf_results.py");
    assert!(!runner.contains("--expected-skips-file"));
    assert!(runner.contains("expected skips are forbidden"));
    assert!(verifier.contains("test_info.get(\"result\") != \"PASSED\""));
    assert!(verifier.contains("suite_module_count_mismatch"));
    assert!(verifier.contains("duplicate_suite_test_id"));
}
