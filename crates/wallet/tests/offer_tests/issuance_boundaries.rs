// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wallet offer validation and request boundaries for issuance.

use std::sync::Mutex;

use openid4vci_types::{
    BatchCredentialIssuance, CredentialOffer, CredentialRequest, Proofs, Reason,
};
use reallyme_openid4vci_wallet::{
    resolve_credential_offer_uri, AuthorizationCode, AuthorizationCodeTokenRequest,
    CredentialOfferFetcher, CredentialOfferGrantType, ValidatedCredentialOffer,
    WalletCredentialRequest, WalletError, WalletResult, WalletStatus,
};
use reallyme_openid_oauth::{AuthorizationServerMetadata, PkceVerifier};
use secrecy::SecretString;

use super::{issuer_metadata, token_authorization_details, valid_code_verifier, StaticFetcher};

#[test]
fn wallet_accepts_advertised_batch_for_both_credential_selectors() -> WalletResult<()> {
    let mut metadata = issuer_metadata()?;
    metadata.batch_credential_issuance = Some(BatchCredentialIssuance { batch_size: 2 });
    let issuance =
        ValidatedCredentialOffer::wallet_initiated(&metadata, metadata.credential_issuer.clone())?;

    let by_configuration = WalletCredentialRequest::for_configuration_id(
        &issuance,
        "pid".to_owned(),
        Some(jwt_batch(&["a.b.c", "d.e.f"])),
        None,
        None,
    )?;
    let by_identifier = WalletCredentialRequest::for_credential_identifier(
        &issuance,
        "credential-1".to_owned(),
        Some(jwt_batch(&["a.b.c", "d.e.f"])),
        None,
        None,
    )?;
    assert_eq!(by_configuration.credential_configuration_id(), Some("pid"));
    assert_eq!(by_identifier.credential_identifier(), Some("credential-1"));
    assert_eq!(
        by_configuration.credential_endpoint(),
        metadata.credential_endpoint
    );
    assert_eq!(
        by_identifier.credential_endpoint(),
        metadata.credential_endpoint
    );
    Ok(())
}

#[test]
fn wallet_rejects_batches_without_support_or_above_the_bound_limit() -> WalletResult<()> {
    let mut metadata = issuer_metadata()?;
    let no_batch =
        ValidatedCredentialOffer::wallet_initiated(&metadata, metadata.credential_issuer.clone())?;
    metadata.batch_credential_issuance = Some(BatchCredentialIssuance { batch_size: 2 });
    let supports_two =
        ValidatedCredentialOffer::wallet_initiated(&metadata, metadata.credential_issuer.clone())?;

    for (issuance, proofs) in [
        (&no_batch, jwt_batch(&["a.b.c", "d.e.f"])),
        (&supports_two, jwt_batch(&["a.b.c", "d.e.f", "g.h.i"])),
    ] {
        let result = WalletCredentialRequest::for_configuration_id(
            issuance,
            "pid".to_owned(),
            Some(proofs),
            None,
            None,
        );
        assert_eq!(
            result.err().map(|error| error.status()),
            Some(WalletStatus::InvalidRequest)
        );
    }
    let request = CredentialRequest {
        credential_configuration_id: Some("pid".to_owned()),
        credential_identifier: None,
        proofs: Some(jwt_batch(&["a.b.c", "d.e.f"])),
        credential_response_encryption: None,
        reallyme_zk_v1_issuance: None,
    };
    metadata.batch_credential_issuance = None;
    assert_eq!(
        WalletCredentialRequest::new_with_issuer_metadata(&supports_two, request, None, &metadata)
            .err()
            .map(|error| error.status()),
        Some(WalletStatus::InvalidRequest)
    );
    Ok(())
}

#[test]
fn wallet_emits_one_request_with_ordered_batch_proofs() -> WalletResult<()> {
    let mut metadata = issuer_metadata()?;
    metadata.batch_credential_issuance = Some(BatchCredentialIssuance { batch_size: 2 });
    let issuance =
        ValidatedCredentialOffer::wallet_initiated(&metadata, metadata.credential_issuer.clone())?;
    let request = WalletCredentialRequest::for_configuration_id(
        &issuance,
        "pid".to_owned(),
        Some(jwt_batch(&["a.b.c", "d.e.f"])),
        None,
        None,
    )?;
    let parsed = CredentialRequest::parse_json(&request.plaintext_json()?)
        .map_err(|_| WalletError::new(WalletStatus::InvalidRequest))?;
    assert_eq!(parsed.credential_configuration_id.as_deref(), Some("pid"));
    assert!(parsed.credential_identifier.is_none());
    assert_eq!(
        parsed.proofs.as_ref(),
        Some(&jwt_batch(&["a.b.c", "d.e.f"]))
    );
    Ok(())
}

fn jwt_batch(values: &[&str]) -> Proofs {
    Proofs {
        jwt: values.iter().map(|value| (*value).to_owned()).collect(),
        di_vp: Vec::new(),
        attestation: Vec::new(),
    }
}

#[test]
fn wallet_rejects_authorization_server_metadata_with_an_invalid_token_endpoint() -> WalletResult<()>
{
    let metadata = issuer_metadata()?;
    let offer = CredentialOffer::authorization_code(
        metadata.credential_issuer.clone(),
        vec!["pid".to_owned()],
        None,
    )
    .map_err(|_| WalletError::new(WalletStatus::InvalidRequest))?;
    let mut authorization = AuthorizationServerMetadata::new(metadata.credential_issuer.clone())
        .map_err(|_| WalletError::new(WalletStatus::InvalidAuthorizationServer))?;
    authorization.token_endpoint = Some("http://issuer.example/token".to_owned());

    let result = ValidatedCredentialOffer::new_with_authorization_server_metadata(
        offer,
        &metadata,
        CredentialOfferGrantType::AuthorizationCode,
        &authorization,
    );
    assert_eq!(
        result.err().map(|error| error.status()),
        Some(WalletStatus::InvalidAuthorizationServer)
    );
    Ok(())
}

#[test]
fn validated_authorization_server_metadata_round_trips_with_exact_issuer_binding(
) -> WalletResult<()> {
    let mut metadata = issuer_metadata()?;
    let server = "https://as.example/issuer/";
    metadata.authorization_servers = Some(vec![server.to_owned()]);
    let offer = CredentialOffer::authorization_code(
        metadata.credential_issuer.clone(),
        vec!["pid".to_owned()],
        None,
    )
    .map_err(|_| WalletError::new(WalletStatus::InvalidRequest))?;
    let mut document = AuthorizationServerMetadata::new(server.to_owned())
        .map_err(|_| WalletError::new(WalletStatus::InvalidAuthorizationServer))?;
    document.token_endpoint = Some("https://as.example/token".to_owned());
    let encoded = document
        .to_json()
        .map_err(|_| WalletError::new(WalletStatus::InvalidAuthorizationServer))?;
    let decoded = AuthorizationServerMetadata::parse_json(&encoded)
        .map_err(|_| WalletError::new(WalletStatus::InvalidAuthorizationServer))?;
    let issuance = ValidatedCredentialOffer::new_with_authorization_server_metadata(
        offer,
        &metadata,
        CredentialOfferGrantType::AuthorizationCode,
        &decoded,
    )?;

    assert_eq!(issuance.authorization_server(), server);
    assert_eq!(issuance.credential_configuration_ids(), ["pid"]);
    Ok(())
}

#[test]
fn authorization_details_never_substitute_the_authorization_server_for_the_issuer(
) -> WalletResult<()> {
    let mut metadata = issuer_metadata()?;
    let issuer = metadata.credential_issuer.clone();
    let server = "https://as.example/issuer";
    assert_eq!(
        ValidatedCredentialOffer::wallet_initiated(&metadata, server.to_owned())
            .err()
            .map(|error| error.status()),
        Some(WalletStatus::InvalidAuthorizationServer)
    );
    metadata.authorization_servers = Some(vec![server.to_owned()]);
    let issuance = ValidatedCredentialOffer::wallet_initiated(&metadata, server.to_owned())?;
    let code = AuthorizationCode::new(SecretString::from("fixture-code".to_owned()))?;
    let verifier = PkceVerifier::new(SecretString::from(valid_code_verifier()))
        .map_err(|_| WalletError::new(WalletStatus::InvalidRequest))?;
    let request = AuthorizationCodeTokenRequest::new_with_authorization_details(
        &issuance,
        &code,
        "https://wallet.example/callback".to_owned(),
        &verifier,
        None,
        &["pid"],
    )?;

    assert_eq!(request.authorization_server(), server);
    let details = token_authorization_details(&request)?;
    assert_eq!(details[0]["locations"], serde_json::json!([issuer]));
    assert_ne!(details[0]["locations"], serde_json::json!([server]));
    Ok(())
}

#[test]
fn authorization_details_type_is_independent_of_the_selected_configuration() -> WalletResult<()> {
    let mut metadata = issuer_metadata()?;
    let alternate_id = "alternate_document";
    let configuration = metadata
        .credential_configurations_supported
        .get("pid")
        .cloned()
        .ok_or_else(|| WalletError::new(WalletStatus::InvalidIssuerMetadata))?;
    metadata
        .credential_configurations_supported
        .insert(alternate_id.to_owned(), configuration);
    let issuance =
        ValidatedCredentialOffer::wallet_initiated(&metadata, metadata.credential_issuer.clone())?;
    let code = AuthorizationCode::new(SecretString::from("fixture-code".to_owned()))?;
    let verifier = PkceVerifier::new(SecretString::from(valid_code_verifier()))
        .map_err(|_| WalletError::new(WalletStatus::InvalidRequest))?;
    let request = AuthorizationCodeTokenRequest::new_with_authorization_details(
        &issuance,
        &code,
        "https://wallet.example/callback".to_owned(),
        &verifier,
        None,
        &[alternate_id, "pid"],
    )?;

    assert_eq!(
        token_authorization_details(&request)?,
        serde_json::json!([
            {"type": "openid_credential", "credential_configuration_id": alternate_id},
            {"type": "openid_credential", "credential_configuration_id": "pid"}
        ])
    );
    Ok(())
}

const REFERENCED_OFFER_URI: &str =
    "openid-credential-offer://?credential_offer_uri=https%3A%2F%2Fissuer.example%2Foffer";

struct OfferBodyFetcher<'a>(WalletResult<&'a str>);

impl CredentialOfferFetcher for OfferBodyFetcher<'_> {
    fn fetch_offer(&self, _credential_offer_uri: &str) -> WalletResult<CredentialOffer> {
        CredentialOffer::parse_json(self.0?).map_err(WalletError::from_offer_validation)
    }
}

#[test]
fn wallet_distinguishes_invalid_fetched_documents_from_retrieval_failure() -> WalletResult<()> {
    let mut offer = CredentialOffer::authorization_code(
        "https://issuer.example".to_owned(),
        vec!["pid".to_owned()],
        None,
    )
    .map_err(WalletError::from_offer_validation)?;
    let valid_body = offer
        .to_json()
        .map_err(WalletError::from_offer_validation)?;
    let valid = OfferBodyFetcher(Ok(&valid_body));
    let resolved = resolve_credential_offer_uri(REFERENCED_OFFER_URI, Some(&valid))?;
    assert_eq!(resolved.credential_configuration_ids, ["pid"]);

    // Use the derived serializer to simulate a remote document that bypassed
    // the validating Credential Offer serializer.
    offer.credential_configuration_ids.push("pid".to_owned());
    let duplicate_body = serde_json::to_string(&offer)
        .map_err(|_| WalletError::new(WalletStatus::InvalidRequest))?;
    let truncated_body = valid_body.trim_end_matches('}');
    for (body, reason) in [
        (
            duplicate_body.as_str(),
            Reason::DuplicateCredentialConfiguration,
        ),
        (truncated_body, Reason::InvalidJson),
    ] {
        let fetcher = OfferBodyFetcher(Ok(body));
        let rejection = resolve_credential_offer_uri(REFERENCED_OFFER_URI, Some(&fetcher)).err();
        assert_eq!(
            rejection.map(|error| error.status()),
            Some(WalletStatus::InvalidRequest)
        );
        assert_eq!(
            rejection
                .and_then(|error| error.offer_validation_error())
                .map(|error| error.reason()),
            Some(reason)
        );
    }

    let retrieval = WalletError::new(WalletStatus::OfferResolutionRequired);
    let unavailable = OfferBodyFetcher(Err(retrieval));
    assert_eq!(
        resolve_credential_offer_uri(REFERENCED_OFFER_URI, Some(&unavailable)).err(),
        Some(retrieval)
    );
    assert_eq!(retrieval.offer_validation_error(), None);
    Ok(())
}

#[test]
fn wallet_preserves_validation_reason_when_rechecking_fetched_offer() -> WalletResult<()> {
    let mut offer = CredentialOffer::authorization_code(
        "https://issuer.example".to_owned(),
        vec!["pid".to_owned()],
        None,
    )
    .map_err(WalletError::from_offer_validation)?;
    offer.credential_configuration_ids.push("pid".to_owned());
    let fetcher = StaticFetcher {
        offer: Mutex::new(Some(offer)),
    };
    assert_eq!(
        resolve_credential_offer_uri(REFERENCED_OFFER_URI, Some(&fetcher))
            .err()
            .and_then(|error| error.offer_validation_error())
            .map(|error| error.reason()),
        Some(Reason::DuplicateCredentialConfiguration)
    );
    Ok(())
}
