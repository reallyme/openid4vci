// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wallet-side token requests bound to a validated issuance context.

use core::fmt::{Debug, Formatter};

use reallyme_openid_oauth::{GrantType, PkceVerifier};
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::build_authorization_details::build_authorization_details;
use crate::error::WalletResult;
use crate::resolve::{CredentialOfferGrantType, ValidatedIssuance};
use crate::secret::{AuthorizationCode, TransactionCode};
use crate::validate::validate_public_string;

/// Token request for the OAuth Authorization Code grant.
///
/// The authorization code and PKCE verifier are bearer credentials. The type
/// keeps both in zeroizing buffers and exposes them only through the token
/// endpoint serialization boundary.
pub struct AuthorizationCodeTokenRequest {
    grant_type: GrantType,
    authorization_server: Zeroizing<String>,
    credential_issuer: Zeroizing<String>,
    code: Zeroizing<String>,
    redirect_uri: Zeroizing<String>,
    code_verifier: Zeroizing<String>,
    client_id: Option<Zeroizing<String>>,
    authorization_details: Option<Zeroizing<String>>,
}

impl AuthorizationCodeTokenRequest {
    /// Builds an authorization-code token request from secret-bearing wrappers.
    pub fn new(
        issuance: &ValidatedIssuance,
        code: &AuthorizationCode,
        redirect_uri: String,
        pkce_verifier: &PkceVerifier,
        client_id: Option<String>,
    ) -> WalletResult<Self> {
        Self::from_verified_pkce(
            issuance,
            code,
            redirect_uri,
            pkce_verifier.expose_secret(),
            client_id,
        )
    }

    /// Builds a request selecting a nonempty subset of the bound configurations
    /// using OpenID4VCI `authorization_details`.
    pub fn new_with_authorization_details(
        issuance: &ValidatedIssuance,
        code: &AuthorizationCode,
        redirect_uri: String,
        pkce_verifier: &PkceVerifier,
        client_id: Option<String>,
        configuration_ids: &[&str],
    ) -> WalletResult<Self> {
        let mut request = Self::new(issuance, code, redirect_uri, pkce_verifier, client_id)?;
        request.authorization_details =
            Some(build_authorization_details(issuance, configuration_ids)?);
        Ok(request)
    }

    fn from_verified_pkce(
        issuance: &ValidatedIssuance,
        code: &AuthorizationCode,
        redirect_uri: String,
        pkce_verifier: &str,
        client_id: Option<String>,
    ) -> WalletResult<Self> {
        let redirect_uri = Zeroizing::new(redirect_uri);
        let client_id = client_id.map(Zeroizing::new);
        issuance.require_grant(CredentialOfferGrantType::AuthorizationCode)?;
        validate_public_string(&redirect_uri)?;
        if let Some(value) = &client_id {
            validate_public_string(value)?;
        }
        Ok(Self {
            grant_type: GrantType::AuthorizationCode,
            authorization_server: Zeroizing::new(issuance.authorization_server().to_owned()),
            credential_issuer: Zeroizing::new(issuance.credential_route(None)?.0.to_owned()),
            code: Zeroizing::new(code.expose_secret().to_owned()),
            redirect_uri,
            code_verifier: Zeroizing::new(pkce_verifier.to_owned()),
            client_id,
            authorization_details: None,
        })
    }

    /// Returns the bound authorization server identifier for token endpoint selection.
    #[must_use]
    pub fn authorization_server(&self) -> &str {
        &self.authorization_server
    }

    /// Checks both issuer bindings before a transport dispatches this grant.
    pub fn validate_issuance(&self, issuance: &ValidatedIssuance) -> WalletResult<()> {
        issuance.require_grant(CredentialOfferGrantType::AuthorizationCode)?;
        if self.authorization_server.as_str() != issuance.authorization_server()
            || self.credential_issuer.as_str() != issuance.credential_route(None)?.0
        {
            return Err(crate::WalletError::new(
                crate::WalletStatus::InvalidAuthorizationServer,
            ));
        }
        Ok(())
    }
}

impl ZeroizeOnDrop for AuthorizationCodeTokenRequest {}

/// Redacts bearer material so accidental `{:?}` logging cannot leak secrets.
impl Debug for AuthorizationCodeTokenRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthorizationCodeTokenRequest")
            .field("grant_type", &self.grant_type)
            .field("code", &"<redacted>")
            .field("redirect_uri", &"<redacted>")
            .field("code_verifier", &"<redacted>")
            .field("client_id", &self.client_id.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl Serialize for AuthorizationCodeTokenRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // The token endpoint requires the raw grant parameters on the wire; this
        // is the single, intentional exposure point for the bearer secrets.
        let mut len = 4;
        len += usize::from(self.client_id.is_some());
        len += usize::from(self.authorization_details.is_some());
        let mut map = serializer.serialize_map(Some(len))?;
        map.serialize_entry("grant_type", &self.grant_type)?;
        map.serialize_entry("code", self.code.as_str())?;
        map.serialize_entry("redirect_uri", self.redirect_uri.as_str())?;
        map.serialize_entry("code_verifier", self.code_verifier.as_str())?;
        if let Some(client_id) = &self.client_id {
            map.serialize_entry("client_id", client_id.as_str())?;
        }
        if let Some(details) = &self.authorization_details {
            map.serialize_entry("authorization_details", details.as_str())?;
        }
        map.end()
    }
}

/// Token request for the OpenID4VCI Pre-Authorized Code grant.
///
/// The pre-authorized code and transaction code are bearer credentials, so this
/// type keeps them in zeroizing buffers, refuses to derive `Debug`/`Clone`/
/// `Deserialize`, and exposes the plaintext only through the deliberate wire
/// `Serialize` boundary that transmits the request to the token endpoint.
pub struct PreAuthorizedTokenRequest {
    grant_type: GrantType,
    authorization_server: String,
    pre_authorized_code: Zeroizing<String>,
    tx_code: Option<Zeroizing<String>>,
    client_id: Option<String>,
    authorization_details: Option<Zeroizing<String>>,
}

impl PreAuthorizedTokenRequest {
    /// Builds a pre-authorized token request from secret-bearing wrappers.
    pub fn new(
        issuance: &ValidatedIssuance,
        tx_code: Option<&TransactionCode>,
        client_id: Option<String>,
    ) -> WalletResult<Self> {
        let pre_authorized_code = issuance.pre_authorized_code()?;
        if let Some(value) = &client_id {
            validate_public_string(value)?;
        }
        Ok(Self {
            grant_type: GrantType::PreAuthorizedCode,
            authorization_server: issuance.authorization_server().to_owned(),
            pre_authorized_code: Zeroizing::new(pre_authorized_code.to_owned()),
            tx_code: tx_code.map(|code| Zeroizing::new(code.expose_secret().to_owned())),
            client_id,
            authorization_details: None,
        })
    }

    /// Builds a request selecting a nonempty subset of the offered configurations
    /// using OpenID4VCI `authorization_details`.
    pub fn new_with_authorization_details(
        issuance: &ValidatedIssuance,
        tx_code: Option<&TransactionCode>,
        client_id: Option<String>,
        configuration_ids: &[&str],
    ) -> WalletResult<Self> {
        let mut request = Self::new(issuance, tx_code, client_id)?;
        request.authorization_details =
            Some(build_authorization_details(issuance, configuration_ids)?);
        Ok(request)
    }

    /// Returns the bound authorization server identifier for token endpoint selection.
    #[must_use]
    pub fn authorization_server(&self) -> &str {
        &self.authorization_server
    }
}

/// Redacts the bearer secrets so accidental `{:?}` logging cannot leak them.
impl Debug for PreAuthorizedTokenRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreAuthorizedTokenRequest")
            .field("grant_type", &self.grant_type)
            .field("pre_authorized_code", &"<redacted>")
            .field("tx_code", &self.tx_code.as_ref().map(|_| "<redacted>"))
            .field("client_id", &self.client_id)
            .finish()
    }
}

impl Serialize for PreAuthorizedTokenRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        // The token endpoint requires the raw grant parameters on the wire; this
        // is the single, intentional exposure point for the bearer secrets.
        let mut len = 2;
        len += usize::from(self.tx_code.is_some());
        len += usize::from(self.client_id.is_some());
        len += usize::from(self.authorization_details.is_some());
        let mut map = serializer.serialize_map(Some(len))?;
        map.serialize_entry("grant_type", &self.grant_type)?;
        map.serialize_entry("pre-authorized_code", self.pre_authorized_code.as_str())?;
        if let Some(tx_code) = &self.tx_code {
            map.serialize_entry("tx_code", tx_code.as_str())?;
        }
        if let Some(client_id) = &self.client_id {
            map.serialize_entry("client_id", client_id)?;
        }
        if let Some(details) = &self.authorization_details {
            map.serialize_entry("authorization_details", details.as_str())?;
        }
        map.end()
    }
}

#[cfg(kani)]
#[path = "tests/token_request_binding_proofs.rs"]
mod token_request_binding_proofs;
