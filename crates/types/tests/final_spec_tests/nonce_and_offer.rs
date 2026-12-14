// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Final-spec nonce and Credential Offer wire boundaries.

use reallyme_openid4vci_types::{
    parse_credential_offer_uri, CredentialOffer, NonceResponse, OpenId4VciError,
    ParsedCredentialOffer, Reason,
};

use super::assert_reason;

#[test]
fn nonce_response_rejects_empty_and_control_character_values() {
    for value in ["", "   ", "challenge\nother"] {
        assert_reason(
            NonceResponse {
                c_nonce: value.to_owned(),
            }
            .validate(),
            Reason::InvalidString,
        );
    }
}

#[test]
fn nonce_response_preserves_the_exact_validated_challenge() -> Result<(), OpenId4VciError> {
    let response = NonceResponse::new("challenge-AB+_3".to_owned())?;
    let parsed = NonceResponse::parse_json(&response.to_json()?)?;
    assert_eq!(parsed, response);
    Ok(())
}

#[test]
fn inline_offer_uri_roundtrips_reserved_characters_in_issuer_state() -> Result<(), OpenId4VciError>
{
    let original = CredentialOffer::authorization_code(
        "https://issuer.example/tenant".to_owned(),
        vec!["pid".to_owned(), "mdl".to_owned()],
        Some("state+with=separators&literal%2F".to_owned()),
    )?;
    let uri = original.to_uri()?;
    let ParsedCredentialOffer::Inline(decoded) = parse_credential_offer_uri(&uri)? else {
        return Err(OpenId4VciError::new(Reason::InvalidUrl));
    };
    assert_eq!(decoded.to_json()?, original.to_json()?);
    Ok(())
}
