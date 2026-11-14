// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Validated access-token authorization passed into issuance providers.

use zeroize::Zeroizing;

use openid4vci_types::CredentialSelector;

use crate::error::{IssuerError, IssuerResult, IssuerStatus};

const MAX_AUTHORIZATION_SUBJECT_HANDLE_BYTES: usize = 4_096;
const GRANT_ID_BYTES: usize = 32;

/// Opaque, high-entropy identifier for one OAuth authorization grant.
///
/// The authorization server must assign a unique value per grant and preserve
/// it across refreshes. Values scoped only to a subject or client cannot
/// distinguish grants that authorize the same credential configuration.
#[derive(zeroize::ZeroizeOnDrop)]
pub struct IssuanceGrantId([u8; GRANT_ID_BYTES]);

impl IssuanceGrantId {
    /// Takes ownership of the stable identifier assigned by the authorization server.
    pub const fn new(bytes: [u8; GRANT_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// Borrows the grant identifier for derivation of a storage key.
    pub const fn as_bytes(&self) -> &[u8; GRANT_ID_BYTES] {
        &self.0
    }
}

/// Validated authorization material that binds issuance to the approved
/// subject/grant without exposing the bearer access token to an issuer.
pub struct IssuanceAuthorization {
    credential_configuration_id: String,
    subject_handle: Zeroizing<String>,
    client_id: Option<Zeroizing<String>>,
    grant_id: Option<IssuanceGrantId>,
    rate_limit_partition: [u8; 32],
}

impl IssuanceAuthorization {
    /// Constructs an authorization context after token/grant validation.
    pub fn new(
        credential_configuration_id: String,
        subject_handle: String,
        rate_limit_partition: [u8; 32],
    ) -> IssuerResult<Self> {
        if credential_configuration_id.is_empty()
            || subject_handle.is_empty()
            || subject_handle.len() > MAX_AUTHORIZATION_SUBJECT_HANDLE_BYTES
            || subject_handle.chars().any(char::is_control)
        {
            return Err(IssuerError::new(IssuerStatus::InvalidRequest));
        }
        Ok(Self {
            credential_configuration_id,
            subject_handle: Zeroizing::new(subject_handle),
            client_id: None,
            grant_id: None,
            rate_limit_partition,
        })
    }

    /// Binds a non-anonymous grant to its OAuth client identifier.
    ///
    /// Proof JWT `iss` remains optional, but when a wallet supplies it the
    /// final specification requires it to equal this identifier. Anonymous
    /// pre-authorized grants intentionally leave this field unset.
    pub fn with_client_id(mut self, client_id: String) -> IssuerResult<Self> {
        if client_id.is_empty()
            || client_id.len() > MAX_AUTHORIZATION_SUBJECT_HANDLE_BYTES
            || client_id.chars().any(char::is_control)
        {
            return Err(IssuerError::new(IssuerStatus::InvalidRequest));
        }
        self.client_id = Some(Zeroizing::new(client_id));
        Ok(self)
    }

    /// Returns the configuration approved by the access-token grant.
    #[must_use]
    pub fn credential_configuration_id(&self) -> &str {
        &self.credential_configuration_id
    }

    /// Returns the host-defined opaque subject/grant handle.
    #[must_use]
    pub fn subject_handle(&self) -> &str {
        self.subject_handle.as_str()
    }

    /// Returns the authenticated OAuth client identifier, when the grant is
    /// not an anonymous pre-authorized flow.
    #[must_use]
    pub fn client_id(&self) -> Option<&str> {
        self.client_id.as_deref().map(String::as_str)
    }

    /// Binds this context to the grant established by token validation.
    #[must_use]
    pub fn with_grant_id(mut self, grant_id: IssuanceGrantId) -> Self {
        self.grant_id = Some(grant_id);
        self
    }

    /// Returns the authenticated grant identifier required by durable resolvers.
    #[must_use]
    pub const fn grant_id(&self) -> Option<&IssuanceGrantId> {
        self.grant_id.as_ref()
    }

    pub(crate) const fn rate_limit_partition(&self) -> &[u8; 32] {
        &self.rate_limit_partition
    }
}

/// The token validator has already resolved any opaque credential identifier.
/// A configuration selector can also be checked directly against the grant.
pub(crate) fn enforce_authorized_configuration(
    selector: &CredentialSelector,
    approved_configuration: &str,
) -> IssuerResult<()> {
    if matches!(
        selector,
        CredentialSelector::ConfigurationId(requested) if requested != approved_configuration
    ) {
        return Err(IssuerError::new(IssuerStatus::UnsupportedCredential));
    }
    Ok(())
}
