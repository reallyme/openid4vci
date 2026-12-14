// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serialization of a source-bound OAuth refresh grant form.

use openid4vci_proto::generated::proto::reallyme::openid4vci::v1::RefreshTokenGrant;
use url::form_urlencoded::Serializer;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use reallyme_openid4vci_wallet::{
    TokenResponseSnapshot, ValidatedIssuance, WalletError, WalletResult, WalletStatus,
};

const GRANT_PARAMETER: &str = "grant_type";
const REFRESH_TOKEN_PARAMETER: &str = "refresh_token";
const CLIENT_ID_PARAMETER: &str = "client_id";
const MAX_FORM_FIELD_BYTES: usize = 16_384;
const PERCENT_ENCODED_BYTE_LENGTH: usize = 3;
const FORM_SEPARATOR_BYTES: usize = 5;

/// A refresh grant prepared from a successful token response.
///
/// The transport resolves the Token Endpoint for the bound Authorization
/// Server and applies that client's authentication and proof policy separately.
pub struct RefreshTokenRequest<'a> {
    authorization_server: &'a str,
    grant: RefreshTokenGrant,
}

impl<'a> RefreshTokenRequest<'a> {
    /// Prepares a refresh grant for the exact issuer and server of the response.
    pub fn new(
        response: &TokenResponseSnapshot,
        issuance: &'a ValidatedIssuance,
        client_id: Option<&str>,
    ) -> WalletResult<Self> {
        let refresh_token = response.refresh_token_for(issuance)?;
        // RFC 6749 Appendix A.17 permits opaque visible ASCII data, including
        // spaces. Do not trim or interpret a value issued by the server.
        if refresh_token.is_empty()
            || refresh_token.len() > MAX_FORM_FIELD_BYTES
            || !refresh_token
                .bytes()
                .all(|byte| matches!(byte, b' '..=b'~'))
        {
            return Err(invalid_form());
        }
        if client_id.is_some_and(|value| {
            value.trim().is_empty()
                || value.len() > MAX_FORM_FIELD_BYTES
                || !value.bytes().all(|byte| matches!(byte, b' '..=b'~'))
        }) {
            return Err(WalletError::new(WalletStatus::InvalidString));
        }
        let mut grant = RefreshTokenGrant::default().with_refresh_token(refresh_token);
        grant.client_id = client_id.map(Into::into);
        Ok(Self {
            authorization_server: issuance.authorization_server(),
            grant,
        })
    }

    /// Identifies the Authorization Server that issued the refresh token.
    #[must_use]
    pub const fn authorization_server(&self) -> &str {
        self.authorization_server
    }

    /// Encodes the standard OAuth `application/x-www-form-urlencoded` body.
    /// The returned buffer owns the only plaintext form copy and wipes on drop.
    pub fn to_form_body(&self) -> WalletResult<Zeroizing<String>> {
        let refresh_token = self.grant.refresh_token.as_str();
        let client_id = self.grant.client_id.as_ref().map(|value| value.as_str());
        // URL encoding uses at most three output bytes per input byte. Reserve
        // once so growth cannot leave the encoded token in a freed allocation.
        let capacity = refresh_token
            .len()
            .checked_add(client_id.map_or(0, str::len))
            .and_then(|length| length.checked_mul(PERCENT_ENCODED_BYTE_LENGTH))
            .and_then(|length| length.checked_add(FIXED_FORM_BYTES))
            .ok_or_else(invalid_form)?;
        let mut body = Serializer::new(String::with_capacity(capacity));
        body.append_pair(GRANT_PARAMETER, REFRESH_TOKEN_PARAMETER);
        body.append_pair(REFRESH_TOKEN_PARAMETER, refresh_token);
        if let Some(client_id) = client_id {
            body.append_pair(CLIENT_ID_PARAMETER, client_id);
        }
        Ok(Zeroizing::new(body.finish()))
    }
}

const FIXED_FORM_BYTES: usize = GRANT_PARAMETER.len()
    + REFRESH_TOKEN_PARAMETER.len()
    + REFRESH_TOKEN_PARAMETER.len()
    + CLIENT_ID_PARAMETER.len()
    + FORM_SEPARATOR_BYTES;

impl core::fmt::Debug for RefreshTokenRequest<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("RefreshTokenRequest([REDACTED])")
    }
}

impl ZeroizeOnDrop for RefreshTokenRequest<'_> {}

const fn invalid_form() -> WalletError {
    WalletError::new(WalletStatus::InvalidRequest)
}
