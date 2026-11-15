// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verifies request binding after offer and issuer metadata syntax validation.

use std::collections::BTreeMap;
use std::mem::ManuallyDrop;

use super::{CredentialOfferGrantType, ValidatedIssuance};
use crate::WalletStatus;
use openid4vci_types::{
    AuthorizationCodeGrant, CredentialOffer, CredentialOfferGrant, IssuerMetadata,
    PreAuthorizedCodeGrant,
};

// These identifiers stand in for values that have passed URL validation.
const ISSUER: &str = "i";
const OTHER_ISSUER: &str = "j";
const ENDPOINT: &str = "e";
const FIRST_SERVER: &str = "a";
const SECOND_SERVER: &str = "b";
const OTHER_SERVER: &str = "c";
const FIRST_CONFIGURATION: &str = "p";
const SECOND_CONFIGURATION: &str = "q";
const UNKNOWN_CONFIGURATION: &str = "x";

#[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
enum OfferCase {
    ApprovedServer,
    IssuerAsServer,
    DifferentIssuer,
    UnapprovedServer,
    UnofferedGrant,
    WrongSelectedGrantHint,
    UnapprovedOtherGrantHint,
    UnadvertisedConfiguration,
}

#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(super::advertises_configuration, advertised_configuration)]
fn offer_requires_trusted_issuer_approved_server_offered_grant_and_supported_configurations() {
    let case: OfferCase = kani::any();
    let grant_type = selected_grant();
    let metadata = ManuallyDrop::new(metadata(case != OfferCase::IssuerAsServer));
    let server = match case {
        OfferCase::IssuerAsServer => ISSUER,
        OfferCase::UnapprovedServer => OTHER_SERVER,
        _ => FIRST_SERVER,
    };
    let selected_hint = match case {
        OfferCase::IssuerAsServer => None,
        OfferCase::WrongSelectedGrantHint => Some(SECOND_SERVER),
        _ => Some(FIRST_SERVER),
    };
    let other_hint = (case == OfferCase::UnapprovedOtherGrantHint).then_some(OTHER_SERVER);
    let (authorization_hint, pre_authorized_hint) = match grant_type {
        CredentialOfferGrantType::AuthorizationCode => (selected_hint, other_hint),
        CredentialOfferGrantType::PreAuthorizedCode => (other_hint, selected_hint),
    };
    let grant_present = case != OfferCase::UnofferedGrant;
    let grants = CredentialOfferGrant {
        authorization_code: (grant_present
            || grant_type == CredentialOfferGrantType::PreAuthorizedCode)
            .then(|| authorization_code_grant(authorization_hint)),
        pre_authorized_code: (grant_present
            || grant_type == CredentialOfferGrantType::AuthorizationCode)
            .then(|| pre_authorized_code_grant(pre_authorized_hint)),
    };
    let configuration_ids = if case == OfferCase::UnadvertisedConfiguration {
        vec![
            FIRST_CONFIGURATION.to_owned(),
            UNKNOWN_CONFIGURATION.to_owned(),
        ]
    } else {
        vec![FIRST_CONFIGURATION.to_owned()]
    };
    let issuer = if case == OfferCase::DifferentIssuer {
        OTHER_ISSUER
    } else {
        ISSUER
    };
    // These synthetic inputs are borrowed by the binding gate. Their
    // destructors are outside the proof of the binding decision.
    let offer = ManuallyDrop::new(CredentialOffer {
        credential_issuer: issuer.to_owned(),
        credential_configuration_ids: configuration_ids,
        grants: Some(grants),
    });

    let result = ValidatedIssuance::validate_offer_binding(&offer, &metadata, grant_type, server);
    let expected = match case {
        OfferCase::ApprovedServer | OfferCase::IssuerAsServer => None,
        OfferCase::DifferentIssuer => Some(WalletStatus::IssuerMetadataIssuerMismatch),
        OfferCase::UnapprovedServer
        | OfferCase::WrongSelectedGrantHint
        | OfferCase::UnapprovedOtherGrantHint => Some(WalletStatus::InvalidAuthorizationServer),
        OfferCase::UnofferedGrant => Some(WalletStatus::MissingRequiredValue),
        OfferCase::UnadvertisedConfiguration => Some(WalletStatus::InvalidRequest),
    };
    assert_eq!(result.as_ref().err().map(|error| error.status()), expected);
}

#[kani::proof]
#[kani::unwind(6)]
fn credential_route_requires_an_authorized_configuration() {
    let explicitly_offered: bool = kani::any();
    let requested = if kani::any() {
        FIRST_CONFIGURATION
    } else if kani::any() {
        SECOND_CONFIGURATION
    } else {
        UNKNOWN_CONFIGURATION
    };
    let mut issuance = ManuallyDrop::new(bound_issuance(selected_grant(), ISSUER));
    if explicitly_offered {
        issuance.credential_configuration_ids = vec![
            FIRST_CONFIGURATION.to_owned(),
            SECOND_CONFIGURATION.to_owned(),
        ];
    }
    let result = issuance.credential_route(Some(requested));

    if requested == FIRST_CONFIGURATION || (requested == SECOND_CONFIGURATION && explicitly_offered)
    {
        assert_eq!(
            result.expect("authorized configuration"),
            (ISSUER, ENDPOINT)
        );
    } else {
        assert_eq!(
            result.err().map(|error| error.status()),
            Some(WalletStatus::InvalidRequest)
        );
    }
}

fn selected_grant() -> CredentialOfferGrantType {
    if kani::any() {
        CredentialOfferGrantType::AuthorizationCode
    } else {
        CredentialOfferGrantType::PreAuthorizedCode
    }
}

pub(crate) fn bound_issuance(
    grant_type: CredentialOfferGrantType,
    server: &str,
) -> ValidatedIssuance {
    ValidatedIssuance {
        offer: Some(offer(ISSUER)),
        grant_type,
        credential_issuer: ISSUER.to_owned(),
        credential_endpoint: ENDPOINT.to_owned(),
        authorization_server: server.to_owned(),
        credential_configuration_ids: vec![FIRST_CONFIGURATION.to_owned()],
        request_encryption: None,
        response_encryption: None,
    }
}

// Backing memory erasure at drop is outside the request authorization proof.
#[allow(dead_code)] // Referenced by the Kani stubs.
pub(crate) fn omit_modeled_erasure<T: Copy + Sized>(
    _destination: *mut T,
    _value: T,
    _count: usize,
) {
}

fn metadata(explicit_servers: bool) -> IssuerMetadata {
    IssuerMetadata {
        credential_issuer: ISSUER.to_owned(),
        authorization_servers: explicit_servers
            .then(|| vec![FIRST_SERVER.to_owned(), SECOND_SERVER.to_owned()]),
        credential_endpoint: ENDPOINT.to_owned(),
        nonce_endpoint: None,
        deferred_credential_endpoint: None,
        notification_endpoint: None,
        preferred_client_status_period: None,
        credential_request_encryption: None,
        credential_response_encryption: None,
        batch_credential_issuance: None,
        display: None,
        issuer_info: None,
        credential_configurations_supported: BTreeMap::new(),
    }
}

// Treat the trusted metadata's advertised keys as a one-element set so the
// offer proof can focus on whether binding enforces membership for each ID.
#[allow(dead_code)] // Referenced by the Kani stub.
fn advertised_configuration(_metadata: &IssuerMetadata, configuration_id: &str) -> bool {
    configuration_id == FIRST_CONFIGURATION
}

fn offer(issuer: &str) -> CredentialOffer {
    CredentialOffer {
        credential_issuer: issuer.to_owned(),
        credential_configuration_ids: vec![FIRST_CONFIGURATION.to_owned()],
        grants: Some(CredentialOfferGrant {
            authorization_code: Some(authorization_code_grant(None)),
            pre_authorized_code: Some(pre_authorized_code_grant(None)),
        }),
    }
}

fn authorization_code_grant(hint: Option<&str>) -> AuthorizationCodeGrant {
    AuthorizationCodeGrant {
        issuer_state: None,
        authorization_server: hint.map(str::to_owned),
    }
}

fn pre_authorized_code_grant(hint: Option<&str>) -> PreAuthorizedCodeGrant {
    PreAuthorizedCodeGrant {
        pre_authorized_code: "p".to_owned(),
        tx_code: None,
        authorization_server: hint.map(str::to_owned),
    }
}
