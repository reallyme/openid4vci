// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! OAuth refresh-form preparation against a source-bound token snapshot.
#![cfg(feature = "reqwest")]
#![allow(clippy::expect_used)]
use openid4vci_http::RefreshTokenRequest;
use openid4vci_types::IssuerMetadata;
use reallyme_openid4vci_wallet::{TokenResponseSnapshot, ValidatedIssuance, WalletStatus};
use url::form_urlencoded;
use zeroize::ZeroizeOnDrop;

fn issuance(issuer: &str, server: &str) -> ValidatedIssuance {
    let metadata = IssuerMetadata::parse_json(&format!(r#"{{
        "credential_issuer":"{issuer}","credential_endpoint":"{issuer}/credential",
        "authorization_servers":["{server}"],
        "credential_configurations_supported":{{"pid":{{"format":"dc+sd-jwt","vct":"urn:example:pid"}}}}
    }}"#)).expect("metadata");
    ValidatedIssuance::wallet_initiated(&metadata, server.to_owned()).expect("issuance")
}
const ORIGINAL: &[u8] = br#"{ "access_token":"old", "token_type":"DPoP", "refresh_token":"refresh", "expires_in":300, "extension":{"nested":[1,true,null,"private"]},"obsolete":true }"#;
#[test]
fn refresh_request_uses_the_effective_token_and_omits_scope() {
    fn protected<T: ZeroizeOnDrop>() {}
    protected::<RefreshTokenRequest<'static>>();
    let issuance = issuance("https://issuer.example", "https://as.example");
    let mut snapshot = TokenResponseSnapshot::from_response(&issuance, ORIGINAL).expect("original");
    snapshot
        .replace_after_refresh(
            TokenResponseSnapshot::from_response(
                &issuance,
                br#"{"access_token":"next","token_type":"DPoP"}"#,
            )
            .expect("valid replacement"),
        )
        .expect("same refresh authority");
    let request = RefreshTokenRequest::new(&snapshot, &issuance, None).expect("request");
    assert_eq!(request.authorization_server(), "https://as.example");
    assert_eq!(
        request.to_form_body().expect("form").as_str(),
        "grant_type=refresh_token&refresh_token=refresh"
    );
    assert_eq!(format!("{request:?}"), "RefreshTokenRequest([REDACTED])");
}

#[test]
fn refresh_request_roundtrips_form_parameters_without_names_or_values_being_injected() {
    let issuance = issuance("https://issuer.example", "https://as.example");
    let snapshot = TokenResponseSnapshot::from_response(
        &issuance,
        br#"{"access_token":"next","token_type":"DPoP","refresh_token":" a&scope=admin+% "}"#,
    )
    .expect("opaque token");
    let request = RefreshTokenRequest::new(&snapshot, &issuance, Some("wallet-client/1"))
        .expect("bound request");
    let body = request.to_form_body().expect("form");
    let mut pairs = form_urlencoded::parse(body.as_bytes());
    assert_eq!(
        pairs.next(),
        Some(("grant_type".into(), "refresh_token".into()))
    );
    assert_eq!(
        pairs.next(),
        Some(("refresh_token".into(), " a&scope=admin+% ".into()))
    );
    assert_eq!(
        pairs.next(),
        Some(("client_id".into(), "wallet-client/1".into()))
    );
    assert!(pairs.next().is_none());
}

#[test]
fn refresh_request_rejects_foreign_issuance_missing_tokens_and_invalid_form_values() {
    let bound = issuance("https://issuer.example", "https://as.example");
    let snapshot = TokenResponseSnapshot::from_response(&bound, ORIGINAL).expect("original");
    for (issuer, server) in [
        ("https://other.example", "https://as.example"),
        ("https://issuer.example", "https://other-as.example"),
    ] {
        let foreign = issuance(issuer, server);
        assert_eq!(
            RefreshTokenRequest::new(&snapshot, &foreign, None)
                .expect_err("foreign issuance")
                .status(),
            WalletStatus::InvalidAuthorizationServer
        );
    }
    assert_eq!(
        RefreshTokenRequest::new(&snapshot, &bound, Some("client\nname"))
            .expect_err("invalid client")
            .status(),
        WalletStatus::InvalidString
    );
    let without_refresh = TokenResponseSnapshot::from_response(
        &bound,
        br#"{"access_token":"next","token_type":"DPoP"}"#,
    )
    .expect("valid without refresh grant");
    assert_eq!(
        RefreshTokenRequest::new(&without_refresh, &bound, None)
            .expect_err("absent token")
            .status(),
        WalletStatus::MissingRequiredValue
    );
    for invalid in ["\\nopaque".to_owned(), "ö".to_owned(), "a".repeat(16_385)] {
        let body =
            format!(r#"{{"access_token":"next","token_type":"DPoP","refresh_token":"{invalid}"}}"#);
        let snapshot =
            TokenResponseSnapshot::from_response(&bound, body.as_bytes()).expect("parsed response");
        assert_eq!(
            RefreshTokenRequest::new(&snapshot, &bound, None)
                .expect_err("invalid token")
                .status(),
            WalletStatus::InvalidRequest
        );
    }
}
