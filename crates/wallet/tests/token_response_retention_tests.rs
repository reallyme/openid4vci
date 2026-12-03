// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Lossless, guarded Token Response retention and refresh boundaries.
#![allow(clippy::expect_used)]
use openid4vci_types::IssuerMetadata;
use reallyme_openid4vci_wallet::{
    TokenResponseSnapshot, ValidatedIssuance, WalletStatus, MAX_TOKEN_RESPONSE_BYTES,
};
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
fn preserves_original_bytes_and_nested_extensions_with_redacted_diagnostics() {
    fn protected<T: ZeroizeOnDrop>() {}
    protected::<TokenResponseSnapshot>();
    let issuance = issuance("https://issuer.example", "https://as.example");
    let snapshot = TokenResponseSnapshot::from_response(&issuance, ORIGINAL).expect("response");
    assert_eq!(snapshot.original_json(), ORIGINAL);
    assert!(snapshot.additional_parameter("extension").is_some());
    assert!(snapshot.additional_parameter("access_token").is_none());
    assert_eq!(snapshot.access_token(), Some("old"));
    assert_eq!(snapshot.token_type(), Some("DPoP"));
    assert_eq!(snapshot.refresh_token(), Some("refresh"));
    let diagnostic = format!("{snapshot:?}");
    assert!(!diagnostic.contains("private"));
    assert!(!diagnostic.contains("refresh"));
    assert!(!diagnostic.contains("as.example"));
}
#[test]
fn refresh_replaces_extensions_and_retains_only_an_omitted_refresh_token() {
    let issuance = issuance("https://issuer.example", "https://as.example");
    let mut snapshot = TokenResponseSnapshot::from_response(&issuance, ORIGINAL).expect("original");
    let body = br#"{"access_token":"new","token_type":"DPoP","extension":false}"#;
    snapshot
        .replace_after_refresh(
            TokenResponseSnapshot::from_response(&issuance, body).expect("replacement"),
        )
        .expect("refresh");
    assert_eq!(snapshot.original_json(), body);
    assert_eq!(snapshot.access_token(), Some("new"));
    assert_eq!(snapshot.refresh_token(), Some("refresh"));
    assert!(snapshot.additional_parameter("obsolete").is_none());
    let replacement = br#"{"access_token":"next","token_type":"DPoP","refresh_token":"rotated"}"#;
    snapshot
        .replace_after_refresh(
            TokenResponseSnapshot::from_response(&issuance, replacement).expect("rotated"),
        )
        .expect("refresh");
    assert_eq!(snapshot.refresh_token(), Some("rotated"));
    assert!(snapshot.additional_parameter("extension").is_none());
}
#[test]
fn refresh_cannot_transfer_tokens_or_extensions_across_issuer_or_server_boundaries() {
    let original = issuance("https://issuer.example", "https://as.example");
    for (issuer, server) in [
        ("https://other.example", "https://as.example"),
        ("https://issuer.example", "https://as-b.example"),
    ] {
        let mut snapshot =
            TokenResponseSnapshot::from_response(&original, ORIGINAL).expect("original");
        let other = issuance(issuer, server);
        let replacement = TokenResponseSnapshot::from_response(&other, ORIGINAL).expect("other");
        assert_eq!(
            snapshot
                .replace_after_refresh(replacement)
                .err()
                .map(|error| error.status()),
            Some(WalletStatus::InvalidAuthorizationServer)
        );
        assert_eq!(snapshot.original_json(), ORIGINAL);
    }
}
#[test]
fn rejects_duplicates_malformed_known_fields_and_resource_exhaustion() {
    let issuance = issuance("https://issuer.example", "https://as.example");
    for body in [
        r#"[]"#,
        r#"null"#,
        r#"{}"#,
        r#"{"access_token":"a","token_type":"DPoP","access_token":"b"}"#,
        r#"{"access_token":"a","token_type":"DPoP","x":{"a":1,"\u0061":2}}"#,
        r#"{"access_token":null,"token_type":"DPoP"}"#,
        r#"{"access_token":"a","token_type":true}"#,
        r#"{"access_token":"a","token_type":"DPoP","expires_in":-1}"#,
        r#"{"access_token":"a","token_type":"DPoP","expires_in":1.5}"#,
        r#"{"access_token":"a","token_type":"DPoP","refresh_token":null}"#,
        r#"{"access_token":"a","token_type":"DPoP","error":"invalid_grant"}"#,
        r#"{"access_token":"a","token_type":"DPoP","x":"earlier-secret","later":"\uD800"}"#,
    ] {
        assert_eq!(
            TokenResponseSnapshot::from_response(&issuance, body.as_bytes())
                .err()
                .map(|error| error.status()),
            Some(WalletStatus::InvalidRequest)
        );
    }
    let too_large = vec![
        b' ';
        MAX_TOKEN_RESPONSE_BYTES
            .checked_add(1)
            .expect("test length")
    ];
    assert!(TokenResponseSnapshot::from_response(&issuance, &too_large).is_err());
    let nested = format!(
        r#"{{"access_token":"a","token_type":"DPoP","x":{}0{}}}"#,
        "[".repeat(33),
        "]".repeat(33)
    );
    assert!(TokenResponseSnapshot::from_response(&issuance, nested.as_bytes()).is_err());
}
