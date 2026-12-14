// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wallet admission of credentials carrying the requested claim set.

use openid4vci_types::{IssuerMetadata, OpenId4VciError, OpenId4VciResult, Reason};
use serde_json::Value;

use crate::{ValidatedIssuance, WalletError, WalletResult, WalletStatus};

impl ValidatedIssuance {
    /// Checks claim presence before accepting a format-verified credential.
    /// The caller supplies the exact Authorization Details it sent to the AS
    /// and a presence check over the authenticated claims of that credential.
    /// Each matching detail must meet its mandatory claim requirements.
    pub fn validate_received_credential_claims(
        &self,
        issuer_metadata: &IssuerMetadata,
        configuration_id: &str,
        authorization_details: &str,
        mut has_verified_claim: impl FnMut(&[Value]) -> OpenId4VciResult<bool>,
    ) -> WalletResult<()> {
        self.validate_request_metadata(issuer_metadata, Some(configuration_id))?;
        if !self.allows_configuration(configuration_id) {
            return Err(WalletError::new(WalletStatus::InvalidRequest));
        }
        issuer_metadata
            .inspect_openid_credential_authorization_details(authorization_details, |details| {
                let mut matching = false;
                for detail in details
                    .iter()
                    .filter(|detail| detail.configuration_id() == configuration_id)
                {
                    matching = true;
                    detail.validate_received_claims(&mut has_verified_claim)?;
                }
                if matching {
                    Ok(())
                } else {
                    Err(OpenId4VciError::new(Reason::MissingRequiredField))
                }
            })
            .map_err(|_| WalletError::new(WalletStatus::InvalidRequest))
    }
}
