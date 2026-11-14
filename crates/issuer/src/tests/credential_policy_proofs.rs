// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Model checks for the production authorization and transport decisions.

use openid4vci_types::CredentialSelector;

use crate::authorization::enforce_authorized_configuration;
use crate::endpoint::enforce_request_transport;
use crate::{IssuerError, IssuerStatus};

#[kani::proof]
#[kani::unwind(5)]
fn configuration_selector_matches_approved_grant() {
    let approved = if kani::any() { "ab" } else { "ac" };
    let requested = if kani::any() { "ab" } else { "ac" };
    let is_identifier = kani::any();
    let selector = if is_identifier {
        CredentialSelector::CredentialIdentifier(requested.to_owned())
    } else {
        CredentialSelector::ConfigurationId(requested.to_owned())
    };
    let result = enforce_authorized_configuration(&selector, approved);

    if is_identifier || approved == requested {
        assert!(result.is_ok());
    } else {
        assert_eq!(
            result.as_ref().err().map(IssuerError::status),
            Some(IssuerStatus::UnsupportedCredential)
        );
    }
}

#[kani::proof]
fn plaintext_transport_cannot_supply_response_encryption() {
    let response_encryption_requested: bool = kani::any();
    let request_encryption_required: bool = kani::any();
    let request_was_decrypted: bool = kani::any();
    let result = enforce_request_transport(
        response_encryption_requested,
        request_encryption_required,
        request_was_decrypted,
    );

    if request_was_decrypted || (!response_encryption_requested && !request_encryption_required) {
        assert!(result.is_ok());
    } else {
        assert_eq!(
            result.as_ref().err().map(IssuerError::status),
            Some(IssuerStatus::EncryptionRequired)
        );
    }
}
