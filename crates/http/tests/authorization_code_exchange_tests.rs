// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! An authorization code and token can only cross their bound issuer context.
#![cfg(feature = "reqwest")]

use openid4vci_http::exchange_authorization_code;
use openid4vci_types::{CredentialOffer, IssuerMetadata};
use reallyme_openid4vci_wallet::{
    AuthorizationCode, AuthorizationCodeTokenRequest, CredentialOfferGrantType, ValidatedIssuance,
    WalletError, WalletResult, WalletStatus,
};
use reallyme_openid_oauth::{AuthorizationServerMetadata, PkceVerifier};
use secrecy::SecretString;
use zeroize::Zeroizing;

const AUTHORITY: &str = "https://as.example";
const RESPONSE: &[u8] =
    br#"{"access_token":"fresh-access-token","token_type":"DPoP","vendor":{"one":true}}"#;

fn issuance(issuer: &str, server: &str) -> WalletResult<ValidatedIssuance> {
    let metadata = IssuerMetadata::parse_json(
        &format!(r#"{{"credential_issuer":"{issuer}","credential_endpoint":"{issuer}/credential",
            "authorization_servers":["{server}"],
            "credential_configurations_supported":{{"pid":{{"format":"dc+sd-jwt","vct":"urn:example:pid"}}}}
        }}"#),
    ).map_err(|_| invalid_request())?;
    let offer =
        CredentialOffer::authorization_code(issuer.to_owned(), vec!["pid".to_owned()], None)
            .map_err(|_| invalid_request())?;
    ValidatedIssuance::new(
        offer,
        &metadata,
        CredentialOfferGrantType::AuthorizationCode,
        server.to_owned(),
    )
}

fn server_metadata(issuer: &str) -> WalletResult<AuthorizationServerMetadata> {
    let mut server =
        AuthorizationServerMetadata::new(issuer.to_owned()).map_err(|_| invalid_request())?;
    server.token_endpoint = Some(format!("{issuer}/token"));
    Ok(server)
}

fn token_request(bound: &ValidatedIssuance) -> WalletResult<AuthorizationCodeTokenRequest> {
    let code = AuthorizationCode::new(SecretString::from("verified-code"))?;
    let pkce = PkceVerifier::new(SecretString::from(
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    ))
    .map_err(|_| invalid_request())?;
    AuthorizationCodeTokenRequest::new(
        bound,
        &code,
        "https://wallet.example/callback".to_owned(),
        &pkce,
        Some("wallet-client".to_owned()),
    )
}

const fn invalid_request() -> WalletError {
    WalletError::new(WalletStatus::InvalidRequest)
}

#[test]
fn exchanges_the_bound_code_once_at_the_selected_token_endpoint() -> WalletResult<()> {
    let issuance = issuance("https://issuer.example", AUTHORITY)?;
    let metadata = server_metadata(AUTHORITY)?;
    let request = token_request(&issuance)?;
    let mut sent = 0;
    let snapshot =
        exchange_authorization_code(&issuance, &metadata, &request, |endpoint, supplied| {
            sent += 1;
            assert_eq!(endpoint, "https://as.example/token");
            assert!(std::ptr::eq(supplied, &request));
            Ok((200, Zeroizing::new(RESPONSE.to_vec())))
        })?;
    assert_eq!(sent, 1);
    assert_eq!(snapshot.access_token(), Some("fresh-access-token"));
    Ok(())
}

#[test]
fn exchange_rejects_cross_issuer_requests_wrong_servers_and_unsuccessful_responses(
) -> WalletResult<()> {
    let original = issuance("https://issuer.example", AUTHORITY)?;
    let other_issuer = issuance("https://another.example", AUTHORITY)?;
    let other_server = server_metadata("https://other-authority.example")?;
    let metadata = server_metadata(AUTHORITY)?;
    let request = token_request(&original)?;
    for (context, server) in [(&other_issuer, &metadata), (&original, &other_server)] {
        let mut sent = false;
        let response = exchange_authorization_code(context, server, &request, |_, _| {
            sent = true;
            Ok((200, Zeroizing::new(RESPONSE.to_vec())))
        });
        assert_eq!(
            response.err().map(|error| error.status()),
            Some(WalletStatus::InvalidAuthorizationServer)
        );
        assert!(!sent);
    }
    for status in [201, 302, 400, 401, 503] {
        assert_eq!(
            exchange_authorization_code(&original, &metadata, &request, |_, _| Ok((
                status,
                Zeroizing::new(RESPONSE.to_vec())
            )))
            .err()
            .map(|error| error.status()),
            Some(WalletStatus::InvalidRequest)
        );
    }
    let malformed = br#"{"access_token":"one","access_token":"two","token_type":"DPoP"}"#;
    assert!(
        exchange_authorization_code(&original, &metadata, &request, |_, _| Ok((
            200,
            Zeroizing::new(malformed.to_vec())
        )))
        .is_err()
    );
    Ok(())
}

#[test]
fn token_exchange_preserves_the_grant_serialization_and_exact_response_bytes() -> WalletResult<()> {
    let issuance = issuance("https://issuer.example", AUTHORITY)?;
    let metadata = server_metadata(AUTHORITY)?;
    let request = token_request(&issuance)?;
    let response = exchange_authorization_code(&issuance, &metadata, &request, |_, request| {
        let grant = serde_json::to_value(request).map_err(|_| invalid_request())?;
        assert_eq!(grant["grant_type"], "authorization_code");
        assert_eq!(grant["code"], "verified-code");
        assert_eq!(grant["client_id"], "wallet-client");
        assert_eq!(grant["redirect_uri"], "https://wallet.example/callback");
        assert!(grant.get("authorization_server").is_none());
        assert!(grant.get("credential_issuer").is_none());
        Ok((200, Zeroizing::new(RESPONSE.to_vec())))
    })?;
    assert_eq!(response.original_json(), RESPONSE);
    assert!(response.additional_parameter("vendor").is_some());
    Ok(())
}
