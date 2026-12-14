// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded, source-bound ownership of extensible OAuth Token Responses.

use reallyme_codec::json::{self, DecodeResult, Limits, Value};
use reallyme_codec_proto::generated::proto::reallyme::codec::v1::codec_json_value::Kind;
use secrecy::{ExposeSecret, SecretString};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{ValidatedIssuance, WalletError, WalletResult, WalletStatus};

/// Maximum accepted Token Response body, including all extension parameters.
pub const MAX_TOKEN_RESPONSE_BYTES: usize = 65_536;
const MAX_TOKEN_RESPONSE_DEPTH: u64 = 32;
const MAX_TOKEN_RESPONSE_ENTRIES: u64 = 256;
const MAX_TOKEN_RESPONSE_NODES: u64 = 4_096;
const MAX_TOKEN_RESPONSE_WORK_BYTES: u64 = 16_777_216;

/// A Token Response received over the authenticated server's transport.
///
/// This is an ownership and shape boundary, not proof of transport authenticity
/// or permission to use an extension. The caller authenticates the endpoint,
/// enforces the selected token type and freshness, and interprets extensions
/// under its deployment policy. Values use Codec's generated wiping JSON
/// contract, including names, nested extensions, and partially decoded input.
/// Original JSON bytes are retained without normalization for lossless export.
pub struct TokenResponseSnapshot {
    document: DecodeResult,
    original_json: Zeroizing<Vec<u8>>,
    credential_issuer: Zeroizing<String>,
    authorization_server: Zeroizing<String>,
    refresh_token: Option<SecretString>,
}

impl TokenResponseSnapshot {
    /// Admit a successful response from the server bound to this issuance.
    ///
    /// Error responses, duplicate members, excessive nesting and resource use,
    /// missing required members, and invalid known member shapes are rejected.
    pub fn from_response(issuance: &ValidatedIssuance, body: &[u8]) -> WalletResult<Self> {
        if body.len() > MAX_TOKEN_RESPONSE_BYTES {
            return Err(invalid_response());
        }
        let limits = Limits {
            input_bytes: Some(
                u64::try_from(MAX_TOKEN_RESPONSE_BYTES).map_err(|_| invalid_response())?,
            ),
            nesting_depth: Some(MAX_TOKEN_RESPONSE_DEPTH),
            container_entries: Some(MAX_TOKEN_RESPONSE_ENTRIES),
            nodes: Some(MAX_TOKEN_RESPONSE_NODES),
            string_bytes: Some(
                u64::try_from(MAX_TOKEN_RESPONSE_BYTES).map_err(|_| invalid_response())?,
            ),
            total_string_bytes: Some(
                u64::try_from(MAX_TOKEN_RESPONSE_BYTES).map_err(|_| invalid_response())?,
            ),
            work_bytes: Some(MAX_TOKEN_RESPONSE_WORK_BYTES),
        };
        let document = json::decode(body, Some(&limits)).map_err(|_| invalid_response())?;
        let root = document.value.as_option().ok_or_else(invalid_response)?;
        if !matches!(root.kind, Some(Kind::ObjectValue(_))) || member(root, "error").is_some() {
            return Err(invalid_response());
        }
        required_text(root, "access_token")?;
        let token_type = required_text(root, "token_type")?;
        if !token_type.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(invalid_response());
        }
        if let Some(value) = member(root, "expires_in") {
            match value.kind.as_ref() {
                Some(Kind::NumberText(text)) if text.as_str().parse::<u64>().is_ok() => {}
                _ => return Err(invalid_response()),
            }
        }
        if member(root, "scope").is_some() {
            required_text(root, "scope")?;
        }
        let refresh_token = if member(root, "refresh_token").is_some() {
            Some(SecretString::from(
                required_text(root, "refresh_token")?.to_owned(),
            ))
        } else {
            None
        };
        Ok(Self {
            document,
            original_json: Zeroizing::new(body.to_vec()),
            credential_issuer: Zeroizing::new(issuance.credential_route(None)?.0.to_owned()),
            authorization_server: Zeroizing::new(issuance.authorization_server().to_owned()),
            refresh_token,
        })
    }

    /// Borrow one untrusted additional parameter from the latest response.
    /// Standard OAuth members are exposed separately and cannot be shadowed.
    #[must_use]
    pub fn additional_parameter(&self, name: &str) -> Option<&Value> {
        if matches!(
            name,
            "access_token" | "token_type" | "expires_in" | "refresh_token" | "scope"
        ) {
            return None;
        }
        member(self.document.value.as_option()?, name)
    }

    /// Borrow the original bytes of the latest server response, including extras.
    /// This exports bearer material; callers must protect any copies they retain.
    #[must_use]
    pub fn original_json(&self) -> &[u8] {
        &self.original_json
    }

    /// Borrow the latest access token without copying it into an ordinary owner.
    #[must_use]
    pub fn access_token(&self) -> Option<&str> {
        text(member(self.document.value.as_option()?, "access_token")?)
    }

    /// Borrow the server's token type. Support and usage policy belongs to the caller.
    #[must_use]
    pub fn token_type(&self) -> Option<&str> {
        text(member(self.document.value.as_option()?, "token_type")?)
    }

    /// Lifetime in seconds from receipt, when the server supplied one.
    /// The caller binds this duration to its trusted receipt clock.
    #[must_use]
    pub fn expires_in(&self) -> Option<u64> {
        match member(self.document.value.as_option()?, "expires_in")?
            .kind
            .as_ref()
        {
            Some(Kind::NumberText(text)) => text.as_str().parse().ok(),
            _ => None,
        }
    }

    /// Borrow the scope supplied by the latest response; no scope is inferred.
    #[must_use]
    pub fn scope(&self) -> Option<&str> {
        text(member(self.document.value.as_option()?, "scope")?)
    }

    /// Borrow the effective refresh token, including one retained under RFC 6749.
    #[must_use]
    pub fn refresh_token(&self) -> Option<&str> {
        self.refresh_token.as_ref().map(ExposeSecret::expose_secret)
    }

    /// Borrows the refresh token for a validated issuance context.
    /// The selected issuance must bind the same Credential Issuer and
    /// Authorization Server as the successful response that supplied the token.
    pub fn refresh_token_for(&self, issuance: &ValidatedIssuance) -> WalletResult<&str> {
        if self.credential_issuer.as_str() != issuance.credential_route(None)?.0
            || self.authorization_server.as_str() != issuance.authorization_server()
        {
            return Err(WalletError::new(WalletStatus::InvalidAuthorizationServer));
        }
        self.refresh_token()
            .ok_or_else(|| WalletError::new(WalletStatus::MissingRequiredValue))
    }

    /// Replace the response after refresh without retaining obsolete extensions.
    ///
    /// RFC 6749 permits omission of a replacement refresh token; only that token
    /// is then retained. Neither extras nor access tokens cross issuer or server
    /// boundaries. Rejection leaves the original snapshot unchanged.
    pub fn replace_after_refresh(&mut self, mut replacement: Self) -> WalletResult<()> {
        if self.credential_issuer != replacement.credential_issuer
            || self.authorization_server != replacement.authorization_server
        {
            return Err(WalletError::new(WalletStatus::InvalidAuthorizationServer));
        }
        if replacement.refresh_token.is_none() {
            replacement.refresh_token = self.refresh_token.take();
        }
        *self = replacement;
        Ok(())
    }
}

impl core::fmt::Debug for TokenResponseSnapshot {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("TokenResponseSnapshot([REDACTED])")
    }
}
impl ZeroizeOnDrop for TokenResponseSnapshot {}

fn member<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    let Some(Kind::ObjectValue(object)) = value.kind.as_ref() else {
        return None;
    };
    object
        .members
        .iter()
        .find(|member| member.name.as_str() == name)?
        .value
        .as_option()
}
fn text(value: &Value) -> Option<&str> {
    match value.kind.as_ref() {
        Some(Kind::StringValue(text)) => Some(text.as_str()),
        _ => None,
    }
}
fn required_text<'a>(value: &'a Value, name: &str) -> WalletResult<&'a str> {
    let value = member(value, name)
        .and_then(text)
        .filter(|value| !value.is_empty());
    value.ok_or_else(invalid_response)
}
const fn invalid_response() -> WalletError {
    WalletError::new(WalletStatus::InvalidRequest)
}
