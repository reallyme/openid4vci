// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Claim admission after the owning credential format authenticates the claims.

use openid4vci_types::{CredentialOffer, IssuerMetadata};
use reallyme_openid4vci_wallet::{
    CredentialOfferGrantType, ValidatedIssuance, WalletError, WalletResult, WalletStatus,
};

const DETAILS: &str = r#"[{"type":"openid_credential","credential_configuration_id":"pid",
    "claims":[{"path":["family_name"],"mandatory":true},
              {"path":["birth_date"]},
              {"path":["nickname"],"mandatory":false}]}]"#;

fn inputs() -> WalletResult<(ValidatedIssuance, IssuerMetadata)> {
    let metadata = IssuerMetadata::parse_json(
        r#"{
        "credential_issuer":"https://issuer.example",
        "credential_endpoint":"https://issuer.example/credential",
        "credential_configurations_supported":{"pid":{"format":"dc+sd-jwt","vct":"urn:example:pid"}}
    }"#,
    )
    .map_err(|_| invalid())?;
    let offer = CredentialOffer::authorization_code(
        metadata.credential_issuer.clone(),
        vec!["pid".to_owned()],
        None,
    )
    .map_err(|_| invalid())?;
    let issuance = ValidatedIssuance::new(
        offer,
        &metadata,
        CredentialOfferGrantType::AuthorizationCode,
        metadata.credential_issuer.clone(),
    )?;
    Ok((issuance, metadata))
}

const fn invalid() -> WalletError {
    WalletError::new(WalletStatus::InvalidRequest)
}

#[test]
fn wallet_accepts_verified_mandatory_claims_with_optional_claims_absent() -> WalletResult<()> {
    let (issuance, metadata) = inputs()?;
    issuance.validate_received_credential_claims(&metadata, "pid", DETAILS, |path| {
        assert_eq!(path, ["family_name"]);
        Ok(true)
    })
}

#[test]
fn wallet_rejects_a_missing_requested_claim_or_different_credential_configuration(
) -> WalletResult<()> {
    let (issuance, metadata) = inputs()?;
    assert_eq!(
        issuance.validate_received_credential_claims(&metadata, "pid", DETAILS, |_| Ok(false)),
        Err(invalid())
    );
    let missing = r#"[{"type":"opaque_extension"}]"#;
    assert_eq!(
        issuance.validate_received_credential_claims(&metadata, "pid", missing, |_| Ok(true)),
        Err(invalid())
    );
    assert_eq!(
        issuance.validate_received_credential_claims(&metadata, "unoffered", DETAILS, |_| Ok(true)),
        Err(invalid())
    );
    Ok(())
}
