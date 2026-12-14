// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Admission of OpenID4VCI rich authorization details against issuer metadata.

use serde_json::Value;
use zeroize::ZeroizeOnDrop;

use super::validate_credential_metadata::{
    nonempty_array, read_claim_descriptions, validate_claim_presence, ClaimDescriptionUsage,
};
use super::{ClaimDescription, IssuerMetadata};
use crate::error::{OpenId4VciError, OpenId4VciResult, Reason};
use crate::validation::{
    parse_json, validate_non_empty_asciiish, zeroize_json_strings, EXTENSIBLE_DOCUMENT_JSON,
};

const OPENID_CREDENTIAL_TYPE: &str = "openid_credential";

struct ParsedAuthorizationDetails(Value);

impl Drop for ParsedAuthorizationDetails {
    fn drop(&mut self) {
        zeroize_json_strings(&mut self.0);
    }
}

impl ZeroizeOnDrop for ParsedAuthorizationDetails {}

/// The claim requirements of one validated `openid_credential` detail.
pub struct RequestedCredentialClaims<'a> {
    configuration_id: &'a str,
    descriptions: Vec<ClaimDescription<'a>>,
}

impl<'a> RequestedCredentialClaims<'a> {
    /// Returns its exact referenced Credential Configuration reference.
    #[must_use]
    pub const fn configuration_id(&self) -> &'a str {
        self.configuration_id
    }

    /// Returns the resolved claim requirements without changing the wire data.
    #[must_use]
    pub fn descriptions(&self) -> &[ClaimDescription<'a>] {
        &self.descriptions
    }

    /// Requires the requested mandatory claims in the authenticated credential.
    /// The format verifier supplies the presence check after signature and
    /// issuer validation so an unauthenticated claim cannot satisfy policy.
    pub fn validate_received_claims(
        &self,
        has_verified_claim: impl FnMut(&[Value]) -> OpenId4VciResult<bool>,
    ) -> OpenId4VciResult<()> {
        validate_claim_presence(&self.descriptions, has_verified_claim)
    }
}

impl IssuerMetadata {
    /// Validates RFC 9396 details of type `openid_credential` against this issuer.
    ///
    /// The caller retains the original form value for authorization. The OAuth
    /// provider decides support for other detail types and for any extensions.
    /// This check does not grant access to the requested configurations.
    pub fn validate_openid_credential_authorization_details(
        &self,
        details: &str,
    ) -> OpenId4VciResult<()> {
        self.inspect_openid_credential_authorization_details(details, |_| Ok(()))
    }

    /// Visits the resolved claims only after all OpenID4VCI details have been
    /// validated. The returned view does not grant access to any configuration.
    pub fn inspect_openid_credential_authorization_details<T>(
        &self,
        details: &str,
        inspect: impl FnOnce(&[RequestedCredentialClaims<'_>]) -> OpenId4VciResult<T>,
    ) -> OpenId4VciResult<T> {
        let details = ParsedAuthorizationDetails(parse_json(details, EXTENSIBLE_DOCUMENT_JSON)?);
        let items = nonempty_array(&details.0)?;
        let mut requested = Vec::with_capacity(items.len());
        for detail in items {
            let detail = detail.as_object().ok_or_else(invalid_details)?;
            let kind = detail
                .get("type")
                .and_then(Value::as_str)
                .ok_or_else(invalid_details)?;
            validate_non_empty_asciiish(kind)?;
            if kind != OPENID_CREDENTIAL_TYPE {
                continue;
            }
            let configuration_id = detail
                .get("credential_configuration_id")
                .and_then(Value::as_str)
                .ok_or_else(invalid_details)?;
            let configuration = self
                .credential_configurations_supported
                .get(configuration_id)
                .ok_or_else(invalid_details)?;
            self.validate_detail_locations(detail.get("locations"))?;
            let descriptions = match detail.get("claims") {
                Some(claims) => read_claim_descriptions(
                    claims,
                    &configuration.format,
                    ClaimDescriptionUsage::AuthorizationDetails,
                )?,
                None => Vec::new(),
            };
            requested.push(RequestedCredentialClaims {
                configuration_id,
                descriptions,
            });
        }
        inspect(&requested)
    }

    fn validate_detail_locations(&self, locations: Option<&Value>) -> OpenId4VciResult<()> {
        let issuer_is_listed = if let Some(locations) = locations {
            let mut issuer_is_listed = false;
            for location in nonempty_array(locations)? {
                let location = location.as_str().ok_or_else(invalid_details)?;
                validate_non_empty_asciiish(location)?;
                issuer_is_listed |= location == self.credential_issuer;
            }
            issuer_is_listed
        } else {
            false
        };
        if (self.authorization_servers.is_some() || locations.is_some()) && !issuer_is_listed {
            return Err(invalid_details());
        }
        Ok(())
    }
}

const fn invalid_details() -> OpenId4VciError {
    OpenId4VciError::new(Reason::InvalidJson)
}
