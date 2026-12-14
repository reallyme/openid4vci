// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verifies request binding after offer and issuer metadata syntax validation.

use std::collections::BTreeMap;
use std::mem::ManuallyDrop;

use super::{
    retain_offer_configurations, validate_offer_binding, CredentialOfferGrantType,
    ValidatedIssuance,
};
use crate::{WalletResult, WalletStatus};
use openid4vci_types::{
    AuthorizationCodeGrant, CredentialConfiguration, CredentialFormat, CredentialOffer,
    CredentialOfferGrant, IssuerMetadata, PreAuthorizedCodeGrant,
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
static ADVERTISED_CONFIGURATION: CredentialConfiguration =
    CredentialConfiguration::new(CredentialFormat::JwtVcJson);
static UNSUPPORTED_CONFIGURATION: CredentialConfiguration = CredentialConfiguration {
    format: CredentialFormat::JwtVcJson,
    scope: None,
    cryptographic_binding_methods_supported: None,
    credential_signing_alg_values_supported: None,
    proof_types_supported: Some(BTreeMap::new()),
    vct: None,
    doctype: None,
    credential_metadata: None,
};

#[derive(Clone, Copy, PartialEq, Eq, kani::Arbitrary)]
enum OfferCase {
    ApprovedServer,
    IssuerAsServer,
    DifferentIssuer,
    UnapprovedServer,
    UnofferedGrant,
    WrongSelectedGrantHint,
    UnapprovedOtherGrantHint,
}

#[kani::proof]
#[kani::unwind(6)]
fn offer_requires_trusted_issuer_approved_server_and_offered_grant() {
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
    let issuer = if case == OfferCase::DifferentIssuer {
        OTHER_ISSUER
    } else {
        ISSUER
    };
    let offer = ManuallyDrop::new(CredentialOffer {
        credential_issuer: issuer.to_owned(),
        credential_configuration_ids: vec![FIRST_CONFIGURATION.to_owned()],
        grants: Some(grants),
    });

    let result = validate_offer_binding(&offer, &metadata, grant_type, server, None);
    let expected = match case {
        OfferCase::ApprovedServer | OfferCase::IssuerAsServer => None,
        OfferCase::DifferentIssuer => Some(WalletStatus::IssuerMetadataIssuerMismatch),
        OfferCase::UnapprovedServer
        | OfferCase::WrongSelectedGrantHint
        | OfferCase::UnapprovedOtherGrantHint => Some(WalletStatus::InvalidAuthorizationServer),
        OfferCase::UnofferedGrant => Some(WalletStatus::MissingRequiredValue),
    };
    assert_eq!(result.err().map(|error| error.status()), expected);
}

fn retain_modeled_offer(first: &str, second: &str) -> ManuallyDrop<WalletResult<Vec<String>>> {
    let metadata = ManuallyDrop::new(metadata(true));
    let offered = ManuallyDrop::new(vec![first.to_owned(), second.to_owned()]);
    ManuallyDrop::new(retain_offer_configurations(&metadata, &offered))
}

// Verify the four modeled offers separately so the checker can resolve each
// configuration lookup before exploring allocation and cleanup paths.
#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(super::advertised_configuration, lookup_modeled_configuration)]
fn offer_keeps_the_usable_configuration() {
    let result = retain_modeled_offer(FIRST_CONFIGURATION, SECOND_CONFIGURATION);
    assert_eq!(
        result.as_ref().expect("usable configuration").as_slice(),
        &[FIRST_CONFIGURATION]
    );
}

#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(super::advertised_configuration, lookup_modeled_configuration)]
fn offer_rejects_two_unsupported_configurations() {
    let result = retain_modeled_offer(SECOND_CONFIGURATION, SECOND_CONFIGURATION);
    assert_eq!(
        result.as_ref().err().map(|error| error.status()),
        Some(WalletStatus::InvalidIssuerMetadata)
    );
}

#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(super::advertised_configuration, lookup_modeled_configuration)]
fn offer_rejects_unadvertised_configuration_after_a_usable_one() {
    let result = retain_modeled_offer(FIRST_CONFIGURATION, UNKNOWN_CONFIGURATION);
    assert_eq!(
        result.as_ref().err().map(|error| error.status()),
        Some(WalletStatus::InvalidRequest)
    );
}

#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(super::advertised_configuration, lookup_modeled_configuration)]
fn offer_rejects_unadvertised_configuration_after_an_unsupported_one() {
    let result = retain_modeled_offer(SECOND_CONFIGURATION, UNKNOWN_CONFIGURATION);
    assert_eq!(
        result.as_ref().err().map(|error| error.status()),
        Some(WalletStatus::InvalidRequest)
    );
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
        authorization_servers_advertised: server != ISSUER,
        credential_configuration_ids: vec![FIRST_CONFIGURATION.to_owned()],
        // With no advertised batch support, the fixture permits one proof.
        max_batch_size: 1,
        request_encryption: None,
        response_encryption: None,
    }
}

// Kani models the erasure writes. The compiler barrier itself uses assembly
// and does not change the memory being modeled.
#[allow(dead_code)] // Referenced by the Kani stubs.
pub(crate) fn omit_assembly_optimization_barrier<T: ?Sized>(_value: &T) {}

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

// Model trusted metadata with one usable configuration and one unsupported
// configuration. The binding code also sees identifiers absent from the map.
#[allow(dead_code)] // Referenced by the Kani stub.
fn lookup_modeled_configuration<'a>(
    _metadata: &'a IssuerMetadata,
    id: &str,
) -> Option<&'a CredentialConfiguration> {
    match id {
        FIRST_CONFIGURATION => Some(&ADVERTISED_CONFIGURATION),
        SECOND_CONFIGURATION => Some(&UNSUPPORTED_CONFIGURATION),
        _ => None,
    }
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
