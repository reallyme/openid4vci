// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Credential Offer resolution.

use openid4vci_types::{
    parse_credential_offer_uri, CredentialConfiguration, CredentialOffer,
    CredentialRequestEncryptionMetadata, CredentialResponseEncryptionMetadata, IssuerMetadata,
    ParsedCredentialOffer,
};
use reallyme_openid_oauth::{AuthorizationServerMetadata, GrantType};

use crate::error::{WalletError, WalletResult, WalletStatus};

/// Grant selected for one validated issuance interaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialOfferGrantType {
    /// OAuth Authorization Code grant.
    AuthorizationCode,
    /// OpenID4VCI Pre-Authorized Code grant.
    PreAuthorizedCode,
}

/// Issuance interaction bound to trusted issuer metadata and one authorization server.
///
/// Offer-initiated interactions additionally retain the validated offer. A
/// wallet-initiated authorization-code interaction has no offer, but still
/// carries the same issuer, authorization-server, and configuration binding.
pub struct ValidatedIssuance {
    offer: Option<CredentialOffer>,
    grant_type: CredentialOfferGrantType,
    credential_issuer: String,
    credential_endpoint: String,
    authorization_server: String,
    authorization_servers_advertised: bool,
    credential_configuration_ids: Vec<String>,
    max_batch_size: u64,
    request_encryption: Option<CredentialRequestEncryptionMetadata>,
    response_encryption: Option<CredentialResponseEncryptionMetadata>,
}

impl core::fmt::Debug for ValidatedIssuance {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ValidatedIssuance")
            .field("credential_issuer", &self.credential_issuer)
            .field("grant_type", &self.grant_type)
            .field("authorization_server", &self.authorization_server)
            .field(
                "credential_configuration_count",
                &self.credential_configuration_ids.len(),
            )
            .finish()
    }
}

impl ValidatedIssuance {
    /// Binds an offer to trusted issuer metadata, one grant, and one authorization server.
    ///
    /// Every offered configuration must be advertised by the issuer. For an
    /// offer without explicit grants, use
    /// [`Self::new_with_authorization_server_metadata`].
    pub fn new(
        offer: CredentialOffer,
        metadata: &IssuerMetadata,
        grant_type: CredentialOfferGrantType,
        authorization_server: String,
    ) -> WalletResult<Self> {
        Self::bind_offer(offer, metadata, grant_type, authorization_server, None)
    }

    /// Binds an offer using trusted metadata from the selected authorization server.
    ///
    /// The caller must authenticate the server metadata against the expected
    /// issuer during discovery. An omitted or empty grant object permits
    /// authorization code only when the selected server supports that grant.
    /// Pre-authorized code always requires the code carried in the offer.
    pub fn new_with_authorization_server_metadata(
        offer: CredentialOffer,
        metadata: &IssuerMetadata,
        grant_type: CredentialOfferGrantType,
        authorization_server: &AuthorizationServerMetadata,
    ) -> WalletResult<Self> {
        authorization_server
            .validate()
            .map_err(|_| WalletError::new(WalletStatus::InvalidAuthorizationServer))?;
        Self::bind_offer(
            offer,
            metadata,
            grant_type,
            authorization_server.issuer.clone(),
            Some(authorization_server),
        )
    }

    fn bind_offer(
        offer: CredentialOffer,
        metadata: &IssuerMetadata,
        grant_type: CredentialOfferGrantType,
        authorization_server: String,
        server_metadata: Option<&AuthorizationServerMetadata>,
    ) -> WalletResult<Self> {
        validate_offer_inputs(&offer, metadata)?;
        validate_offer_binding(
            &offer,
            metadata,
            grant_type,
            &authorization_server,
            server_metadata,
        )?;
        let credential_configuration_ids =
            retain_offer_configurations(metadata, &offer.credential_configuration_ids)?;
        Ok(Self {
            credential_issuer: metadata.credential_issuer.clone(),
            credential_endpoint: metadata.credential_endpoint.clone(),
            credential_configuration_ids,
            offer: Some(offer),
            grant_type,
            authorization_server,
            authorization_servers_advertised: metadata.authorization_servers.is_some(),
            max_batch_size: credential_request_batch_limit(metadata),
            request_encryption: metadata.credential_request_encryption.clone(),
            response_encryption: metadata.credential_response_encryption.clone(),
        })
    }

    /// Binds a wallet-initiated authorization-code flow to validated metadata.
    ///
    /// This constructor deliberately has no Credential Offer input. Supported
    /// configuration identifiers come from the metadata that established the
    /// issuer boundary for the interaction.
    pub fn wallet_initiated(
        metadata: &IssuerMetadata,
        authorization_server: String,
    ) -> WalletResult<Self> {
        metadata
            .validate()
            .map_err(|_| WalletError::new(WalletStatus::InvalidIssuerMetadata))?;
        if !allows_authorization_server(metadata, &authorization_server) {
            return Err(WalletError::new(WalletStatus::InvalidAuthorizationServer));
        }
        let credential_configuration_ids: Vec<_> = metadata
            .credential_configurations_supported
            .iter()
            .filter(|(_, configuration)| supports_configuration(configuration))
            .map(|(id, _)| id.clone())
            .collect();
        require_usable_configurations(&credential_configuration_ids)?;
        Ok(Self {
            offer: None,
            grant_type: CredentialOfferGrantType::AuthorizationCode,
            credential_issuer: metadata.credential_issuer.clone(),
            credential_endpoint: metadata.credential_endpoint.clone(),
            authorization_server,
            credential_configuration_ids,
            authorization_servers_advertised: metadata.authorization_servers.is_some(),
            max_batch_size: credential_request_batch_limit(metadata),
            request_encryption: metadata.credential_request_encryption.clone(),
            response_encryption: metadata.credential_response_encryption.clone(),
        })
    }

    /// Returns the authorization server to which this interaction is bound.
    #[must_use]
    pub fn authorization_server(&self) -> &str {
        &self.authorization_server
    }

    /// Returns the offer's usable configurations in offer order, or the usable
    /// advertised configurations for wallet-initiated issuance.
    #[must_use]
    pub fn credential_configuration_ids(&self) -> &[String] {
        &self.credential_configuration_ids
    }

    pub(crate) fn authorization_detail_location(&self) -> Option<&str> {
        self.authorization_servers_advertised
            .then_some(self.credential_issuer.as_str())
    }

    pub(crate) fn authorization_code_issuer_state(&self) -> Option<&str> {
        self.offer
            .as_ref()?
            .grants
            .as_ref()?
            .authorization_code
            .as_ref()?
            .issuer_state
            .as_deref()
    }

    pub(crate) fn credential_route(
        &self,
        configuration_id: Option<&str>,
    ) -> WalletResult<(&str, &str)> {
        if configuration_id
            .is_some_and(|configuration_id| !self.allows_configuration(configuration_id))
        {
            return Err(WalletError::new(WalletStatus::InvalidRequest));
        }
        Ok((&self.credential_issuer, &self.credential_endpoint))
    }

    pub(crate) fn require_grant(&self, expected: CredentialOfferGrantType) -> WalletResult<()> {
        if self.grant_type != expected {
            return Err(WalletError::new(WalletStatus::InvalidRequest));
        }
        Ok(())
    }

    pub(crate) fn pre_authorized_code(&self) -> WalletResult<&str> {
        self.require_grant(CredentialOfferGrantType::PreAuthorizedCode)?;
        self.offer
            .as_ref()
            .ok_or_else(|| WalletError::new(WalletStatus::MissingRequiredValue))?
            .grants
            .as_ref()
            .and_then(|grants| grants.pre_authorized_code.as_ref())
            .map(|grant| grant.pre_authorized_code.as_str())
            .ok_or_else(|| WalletError::new(WalletStatus::MissingRequiredValue))
    }

    pub(crate) fn allows_configuration(&self, configuration_id: &str) -> bool {
        self.credential_configuration_ids
            .iter()
            .any(|offered| offered == configuration_id)
    }

    pub(crate) const fn max_batch_size(&self) -> u64 {
        self.max_batch_size
    }

    pub(crate) const fn request_encryption_metadata(
        &self,
    ) -> Option<&CredentialRequestEncryptionMetadata> {
        self.request_encryption.as_ref()
    }

    pub(crate) const fn response_encryption_metadata(
        &self,
    ) -> Option<&CredentialResponseEncryptionMetadata> {
        self.response_encryption.as_ref()
    }

    pub(crate) fn validate_request_metadata(
        &self,
        metadata: &IssuerMetadata,
        configuration_id: Option<&str>,
    ) -> WalletResult<()> {
        if self.credential_issuer != metadata.credential_issuer
            || self.credential_endpoint != metadata.credential_endpoint
            || self.request_encryption != metadata.credential_request_encryption
            || self.response_encryption != metadata.credential_response_encryption
        {
            return Err(WalletError::new(WalletStatus::IssuerMetadataIssuerMismatch));
        }
        if !allows_authorization_server(metadata, &self.authorization_server) {
            return Err(WalletError::new(WalletStatus::InvalidAuthorizationServer));
        }
        if configuration_id.is_some_and(|id| {
            !advertised_configuration(metadata, id).is_some_and(supports_configuration)
        }) {
            return Err(WalletError::new(WalletStatus::InvalidRequest));
        }
        Ok(())
    }
}

pub(crate) fn credential_request_batch_limit(metadata: &IssuerMetadata) -> u64 {
    // OpenID4VCI advertises batch support explicitly. Without it the wallet
    // can send at most one proof in a request to the Credential Endpoint.
    metadata
        .batch_credential_issuance
        .as_ref()
        .map_or(1, |batch| batch.batch_size)
}

/// Backwards-compatible name for offer-bound issuance interactions.
///
/// New wallet-initiated code should name [`ValidatedIssuance`] directly.
pub type ValidatedCredentialOffer = ValidatedIssuance;

/// Fetches a referenced Credential Offer.
pub trait CredentialOfferFetcher {
    /// Resolves the HTTPS `credential_offer_uri` value into a validated offer.
    ///
    /// Implementations are a security boundary: they must disable redirects,
    /// resolve every DNS answer before connecting, reject loopback, private,
    /// link-local, multicast, and otherwise non-public addresses, pin the
    /// selected address for the connection to prevent DNS rebinding, enforce a
    /// bounded response body, and send no ambient credentials.
    ///
    /// Use [`WalletError::from_offer_validation`] for errors from decoding or
    /// validating the retrieved document. Use [`WalletStatus::OfferResolutionRequired`]
    /// for retrieval failures.
    fn fetch_offer(&self, credential_offer_uri: &str) -> WalletResult<CredentialOffer>;
}

/// Binds every authorization-server hint in an offer to issuer metadata.
///
/// When metadata omits `authorization_servers`, OpenID4VCI defines the
/// Credential Issuer itself as the authorization server. Hints are valid only
/// when metadata lists multiple distinct servers and names the hinted server.
/// Validate both grants before any code can be sent to an authorization server.
pub fn validate_offer_authorization_servers(
    offer: &CredentialOffer,
    metadata: &IssuerMetadata,
) -> WalletResult<()> {
    validate_offer_inputs(offer, metadata)?;
    validate_offer_server_bindings(offer, metadata)
}

fn validate_offer_inputs(offer: &CredentialOffer, metadata: &IssuerMetadata) -> WalletResult<()> {
    offer
        .validate()
        .map_err(|_| WalletError::new(WalletStatus::InvalidRequest))?;
    metadata
        .validate()
        .map_err(|_| WalletError::new(WalletStatus::InvalidIssuerMetadata))
}

fn validate_offer_binding(
    offer: &CredentialOffer,
    metadata: &IssuerMetadata,
    grant_type: CredentialOfferGrantType,
    authorization_server: &str,
    server_metadata: Option<&AuthorizationServerMetadata>,
) -> WalletResult<()> {
    validate_offer_server_bindings(offer, metadata)?;
    if !allows_authorization_server(metadata, authorization_server) {
        return Err(WalletError::new(WalletStatus::InvalidAuthorizationServer));
    }
    validate_grant(offer, grant_type, authorization_server, server_metadata)
}

fn retain_offer_configurations(
    metadata: &IssuerMetadata,
    offered_ids: &[String],
) -> WalletResult<Vec<String>> {
    let mut configuration_ids = Vec::new();
    for id in offered_ids {
        let configuration = advertised_configuration(metadata, id)
            .ok_or_else(|| WalletError::new(WalletStatus::InvalidRequest))?;
        if supports_configuration(configuration) {
            configuration_ids.push(id.clone());
        }
    }
    require_usable_configurations(&configuration_ids)?;
    Ok(configuration_ids)
}

fn allows_authorization_server(metadata: &IssuerMetadata, candidate: &str) -> bool {
    metadata.authorization_servers.as_ref().map_or_else(
        || candidate == metadata.credential_issuer,
        |servers| servers.iter().any(|server| server == candidate),
    )
}

fn advertised_configuration<'a>(
    metadata: &'a IssuerMetadata,
    id: &str,
) -> Option<&'a CredentialConfiguration> {
    metadata.credential_configurations_supported.get(id)
}

fn supports_configuration(configuration: &CredentialConfiguration) -> bool {
    configuration
        .proof_types_supported
        .as_ref()
        .is_none_or(|proofs| {
            proofs.iter().any(|(kind, proof)| match kind.as_str() {
                "jwt" | "di_vp" => true,
                "attestation" => proof.key_attestations_required.is_some(),
                _ => false,
            })
        })
}

fn require_usable_configurations(configurations: &[String]) -> WalletResult<()> {
    if configurations.is_empty() {
        return Err(WalletError::new(WalletStatus::InvalidIssuerMetadata));
    }
    Ok(())
}

fn validate_grant(
    offer: &CredentialOffer,
    grant_type: CredentialOfferGrantType,
    authorization_server: &str,
    server_metadata: Option<&AuthorizationServerMetadata>,
) -> WalletResult<()> {
    let advertised = offer.grants.as_ref().filter(|grants| {
        grants.authorization_code.is_some() || grants.pre_authorized_code.is_some()
    });
    let Some(grants) = advertised else {
        // Without an offer code, discovery cannot supply the pre-authorized
        // grant's bearer credential. RFC 8414 defaults to authorization code
        // when the server's supported grant list is absent.
        if grant_type == CredentialOfferGrantType::AuthorizationCode
            && server_metadata.is_some_and(|metadata| {
                metadata
                    .grant_types_supported
                    .as_ref()
                    .is_none_or(|grants| grants.contains(&GrantType::AuthorizationCode))
            })
        {
            return Ok(());
        }
        return Err(WalletError::new(WalletStatus::MissingRequiredValue));
    };
    let hint = match grant_type {
        CredentialOfferGrantType::AuthorizationCode => grants
            .authorization_code
            .as_ref()
            .map(|grant| grant.authorization_server.as_deref()),
        CredentialOfferGrantType::PreAuthorizedCode => grants
            .pre_authorized_code
            .as_ref()
            .map(|grant| grant.authorization_server.as_deref()),
    }
    .ok_or_else(|| WalletError::new(WalletStatus::MissingRequiredValue))?;
    if hint.is_some_and(|hint| hint != authorization_server) {
        return Err(WalletError::new(WalletStatus::InvalidAuthorizationServer));
    }
    Ok(())
}

fn validate_offer_server_bindings(
    offer: &CredentialOffer,
    metadata: &IssuerMetadata,
) -> WalletResult<()> {
    if offer.credential_issuer != metadata.credential_issuer {
        return Err(WalletError::new(WalletStatus::IssuerMetadataIssuerMismatch));
    }
    if let Some(grants) = &offer.grants {
        let authorization_code_hint = grants
            .authorization_code
            .as_ref()
            .and_then(|grant| grant.authorization_server.as_deref());
        let pre_authorized_hint = grants
            .pre_authorized_code
            .as_ref()
            .and_then(|grant| grant.authorization_server.as_deref());
        let hint_is_unapproved = |hint: &str| {
            !metadata
                .authorization_servers
                .as_ref()
                .is_some_and(|servers| {
                    servers.iter().any(|server| server == hint)
                        && servers.iter().any(|server| server != hint)
                })
        };
        if authorization_code_hint.is_some_and(hint_is_unapproved)
            || pre_authorized_hint.is_some_and(hint_is_unapproved)
        {
            return Err(WalletError::new(WalletStatus::InvalidAuthorizationServer));
        }
    }
    Ok(())
}

/// Resolves an inline or referenced Credential Offer URI.
pub fn resolve_credential_offer_uri(
    uri: &str,
    fetcher: Option<&dyn CredentialOfferFetcher>,
) -> WalletResult<CredentialOffer> {
    match parse_credential_offer_uri(uri)
        .map_err(|_| WalletError::new(WalletStatus::InvalidRequest))?
    {
        ParsedCredentialOffer::Inline(offer) => Ok(offer),
        ParsedCredentialOffer::Reference(reference) => {
            let Some(fetcher) = fetcher else {
                return Err(WalletError::new(WalletStatus::OfferResolutionRequired));
            };
            let offer = fetcher.fetch_offer(&reference)?;
            offer
                .validate()
                .map_err(WalletError::from_offer_validation)?;
            Ok(offer)
        }
    }
}

#[cfg(kani)]
#[path = "tests/issuance_binding_proofs.rs"]
pub(crate) mod issuance_binding_proofs;
