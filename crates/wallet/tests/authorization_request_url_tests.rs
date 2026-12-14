// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Issuance-bound direct and pushed authorization requests.

use std::collections::BTreeMap;

use openid4vci_types::{CredentialOffer, IssuerMetadata};
use reallyme_openid4vci_wallet::{
    CredentialOfferGrantType, ValidatedIssuance, WalletError, WalletResult, WalletStatus,
};
use reallyme_openid_oauth::{
    AuthorizationServerMetadata, GrantType, ParRequest, ParResponse, PkceVerifier,
};
use secrecy::SecretString;
use url::Url;

const AS: &str = "https://as.example";
const CLIENT: &str = "wallet-client";
const CALLBACK: &str = "https://wallet.example/callback";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

fn metadata() -> WalletResult<IssuerMetadata> {
    IssuerMetadata::parse_json(
        r#"{
        "credential_issuer":"https://issuer.example",
        "credential_endpoint":"https://issuer.example/credential",
        "authorization_servers":["https://as.example"],
        "credential_configurations_supported":{"pid":{"format":"dc+sd-jwt","vct":"urn:example:pid"}}
    }"#,
    )
    .map_err(|_| invalid())
}

fn issuance() -> WalletResult<ValidatedIssuance> {
    let offer = CredentialOffer::authorization_code(
        "https://issuer.example".to_owned(),
        vec!["pid".to_owned()],
        Some("issuer/state+value".to_owned()),
    )
    .map_err(|_| invalid())?;
    ValidatedIssuance::new(
        offer,
        &metadata()?,
        CredentialOfferGrantType::AuthorizationCode,
        AS.to_owned(),
    )
}

fn server(endpoint: &str) -> WalletResult<AuthorizationServerMetadata> {
    let mut server = AuthorizationServerMetadata::new(AS.to_owned()).map_err(|_| invalid())?;
    server.authorization_endpoint = Some(endpoint.to_owned());
    Ok(server)
}

fn par_request() -> WalletResult<ParRequest> {
    let verifier = PkceVerifier::new(SecretString::from(VERIFIER)).map_err(|_| invalid())?;
    let mut request = ParRequest::authorization_code(
        CLIENT.to_owned(),
        CALLBACK.to_owned(),
        verifier.challenge(),
    )
    .map_err(|_| invalid())?;
    request.state = Some("wallet&state=value".to_owned());
    request.issuer_state = Some("issuer/state+value".to_owned());
    request.scope = Some("pid".to_owned());
    Ok(request)
}

const fn invalid() -> WalletError {
    WalletError::new(WalletStatus::InvalidRequest)
}

#[test]
fn builds_a_direct_request_from_the_bound_issuer_state_and_s256_pkce() -> WalletResult<()> {
    let issuance = issuance()?;
    let request = par_request()?;
    let url =
        issuance.authorization_request_url(&server("https://as.example/authorize")?, &request)?;
    let parsed = Url::parse(&url).map_err(|_| invalid())?;
    assert_eq!(parsed.path(), "/authorize");
    let values = parsed.query_pairs().collect::<BTreeMap<_, _>>();
    assert_eq!(values.get("client_id").map(AsRef::as_ref), Some(CLIENT));
    assert_eq!(values.get("response_type").map(AsRef::as_ref), Some("code"));
    assert_eq!(
        values.get("redirect_uri").map(AsRef::as_ref),
        Some(CALLBACK)
    );
    assert_eq!(
        values.get("state").map(AsRef::as_ref),
        request.state.as_deref()
    );
    assert_eq!(
        values.get("issuer_state").map(AsRef::as_ref),
        request.issuer_state.as_deref()
    );
    assert_eq!(
        values.get("code_challenge_method").map(AsRef::as_ref),
        Some("S256")
    );
    assert_eq!(
        values.get("code_challenge").map(AsRef::as_ref),
        Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    );
    assert!(!values.contains_key("code_verifier"));
    Ok(())
}

#[test]
fn direct_request_roundtrips_bounded_extensions_and_preconfigured_endpoint_values(
) -> WalletResult<()> {
    let issuance = issuance()?;
    let mut request = par_request()?;
    request.authorization_details = Some(r#"[{"type":"openid_credential","credential_configuration_id":"pid","locations":["https://issuer.example"]}]"#.to_owned());
    let url = issuance.authorization_request_url(
        &server("https://as.example/authorize?tenant=clinic")?,
        &request,
    )?;
    let parsed = Url::parse(&url).map_err(|_| invalid())?;
    let values = parsed.query_pairs().collect::<BTreeMap<_, _>>();
    assert_eq!(values.get("tenant").map(AsRef::as_ref), Some("clinic"));
    assert_eq!(
        values.get("authorization_details").map(AsRef::as_ref),
        request.authorization_details.as_deref()
    );
    Ok(())
}

#[test]
fn rejects_server_substitution_query_collisions_and_changed_issuer_state() -> WalletResult<()> {
    let issuance = issuance()?;
    let request = par_request()?;
    for endpoint in [
        "https://as.example/authorize?%73tate=foreign",
        "https://as.example/authorize?request_uri=foreign",
    ] {
        assert_eq!(
            issuance
                .authorization_request_url(&server(endpoint)?, &request)
                .err()
                .map(|error| error.status()),
            Some(WalletStatus::InvalidAuthorizationServer)
        );
    }
    let mut mismatched = server("https://as.example/authorize")?;
    mismatched.issuer = "https://as.example/substituted".to_owned();
    assert_eq!(
        issuance
            .authorization_request_url(&mismatched, &request)
            .err()
            .map(|error| error.status()),
        Some(WalletStatus::InvalidAuthorizationServer)
    );

    let mut request = par_request()?;
    request.issuer_state = None;
    assert_eq!(
        issuance
            .authorization_request_url(&server("https://as.example/authorize")?, &request)
            .err()
            .map(|error| error.status()),
        Some(WalletStatus::InvalidRequest)
    );
    Ok(())
}

#[test]
fn continues_pushed_issuance_without_repeating_its_private_parameters() -> WalletResult<()> {
    let issuance = issuance()?;
    let mut bound = server("https://as.example/authorize")?;
    bound.pushed_authorization_request_endpoint = Some("https://as.example/par".to_owned());
    bound.require_pushed_authorization_requests = Some(true);
    bound.grant_types_supported = Some(vec![GrantType::AuthorizationCode]);
    let request = par_request()?;
    assert_eq!(
        issuance
            .authorization_request_url(&bound, &request)
            .err()
            .map(|error| error.status()),
        Some(WalletStatus::InvalidRequest)
    );
    let response = ParResponse {
        request_uri: "urn:ietf:params:oauth:request_uri:opaque%2Bvalue".to_owned(),
        expires_in: 60,
    };
    let url = issuance.pushed_authorization_request_url(&bound, CLIENT, &response, 100, 159)?;
    let parsed = Url::parse(&url).map_err(|_| invalid())?;
    let pairs = parsed
        .query_pairs()
        .into_owned()
        .collect::<BTreeMap<_, _>>();
    assert_eq!(
        pairs,
        BTreeMap::from([
            ("client_id".to_owned(), CLIENT.to_owned()),
            ("request_uri".to_owned(), response.request_uri.clone())
        ])
    );
    let mut expired = response;
    expired.expires_in = 0;
    assert_eq!(
        issuance
            .pushed_authorization_request_url(&bound, CLIENT, &expired, 100, 100)
            .err()
            .map(|error| error.status()),
        Some(WalletStatus::InvalidRequest)
    );
    Ok(())
}

#[test]
fn rejects_pushed_expiry_clock_rollback_and_foreign_servers() -> WalletResult<()> {
    let issuance = issuance()?;
    let mut bound = server("https://as.example/authorize")?;
    bound.pushed_authorization_request_endpoint = Some("https://as.example/par".to_owned());
    let response = ParResponse {
        request_uri: "urn:ietf:params:oauth:request_uri:opaque".to_owned(),
        expires_in: 60,
    };
    for now in [99, 160, u64::MAX] {
        assert_eq!(
            issuance
                .pushed_authorization_request_url(&bound, CLIENT, &response, 100, now)
                .err()
                .map(|error| error.status()),
            Some(WalletStatus::InvalidRequest)
        );
    }
    bound.issuer = "https://as.example/foreign".to_owned();
    assert_eq!(
        issuance
            .pushed_authorization_request_url(&bound, CLIENT, &response, 100, 159)
            .err()
            .map(|error| error.status()),
        Some(WalletStatus::InvalidAuthorizationServer)
    );
    Ok(())
}

#[test]
fn pushed_request_roundtrips_opaque_uri_and_client_identifier_without_decoding_them_twice(
) -> WalletResult<()> {
    let issuance = issuance()?;
    let response = ParResponse {
        request_uri: "urn:ietf:params:oauth:request_uri:abc%252Fdef%3Fclient_id%3Dforeign"
            .to_owned(),
        expires_in: 60,
    };
    let mut bound = server("https://as.example/authorize?tenant=clinic")?;
    bound.pushed_authorization_request_endpoint = Some("https://as.example/par".to_owned());
    let url =
        issuance.pushed_authorization_request_url(&bound, "wallet+browser", &response, 100, 110)?;
    let parsed = Url::parse(&url).map_err(|_| invalid())?;
    let values = parsed.query_pairs().collect::<BTreeMap<_, _>>();
    assert_eq!(values.get("tenant").map(AsRef::as_ref), Some("clinic"));
    assert_eq!(
        values.get("client_id").map(AsRef::as_ref),
        Some("wallet+browser")
    );
    assert_eq!(
        values.get("request_uri").map(AsRef::as_ref),
        Some(response.request_uri.as_str())
    );
    Ok(())
}
