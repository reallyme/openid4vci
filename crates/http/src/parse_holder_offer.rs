// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Parse Wallet Credential Offer launches into bounded, privacy-safe status snapshots.

use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as pb;
use openid4vci_proto::GuardedText;
use openid4vci_proto_codec::convert::credential_offer_from_proto;
use openid4vci_proto_codec::{decode_proto, encode_proto, OpenId4VciProtoJson};
use openid4vci_types::{
    build_credential_offer_uri, parse_credential_offer_uri, CredentialOffer, ParsedCredentialOffer,
};
use reallyme_openid4vci_wallet::{resolve_credential_offer_uri, WalletStatus};
use url::form_urlencoded;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    holder_harness_flow_summary::flow_outcome_to_proto, respond_holder_harness::Problem,
    HolderHarnessFlowOutcome,
};

pub(super) const OFFER_URI_BASE: &str = "openid-credential-offer://";

pub(super) fn proto_offer_uri(mut request: pb::LaunchOfferRequest) -> Result<String, Problem> {
    use pb::launch_offer_request::Offer;
    match request.offer.as_mut().ok_or(Problem::InvalidRequest)? {
        Offer::CredentialOfferLaunchUri(uri) => Ok(take_proto_text(uri)),
        Offer::CredentialOfferUri(uri) => Ok(reference_offer_uri(uri.as_str())),
        Offer::CredentialOffer(offer) => {
            let offer = credential_offer_from_proto(core::mem::take(offer.as_mut()))
                .map_err(|_| Problem::InvalidRequest)?;
            inline_offer_uri(&offer)
        }
    }
}

fn inline_offer_uri(offer: &CredentialOffer) -> Result<String, Problem> {
    let validated_json = Zeroizing::new(offer.to_json().map_err(|_| Problem::InvalidRequest)?);
    build_credential_offer_uri(OFFER_URI_BASE, validated_json.as_str())
        .map_err(|_| Problem::InvalidRequest)
}

fn reference_offer_uri(reference: &str) -> String {
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    serializer.append_pair("credential_offer_uri", reference);
    [OFFER_URI_BASE, "?", serializer.finish().as_str()].concat()
}

pub(super) fn parse_offer_launch(launch_uri: &str) -> Result<ParsedHarnessOffer, Problem> {
    match resolve_credential_offer_uri(launch_uri, None) {
        Ok(offer) => Ok(ParsedHarnessOffer::Inline(offer)),
        Err(error) if error.status() == WalletStatus::OfferResolutionRequired => {
            match parse_credential_offer_uri(launch_uri).map_err(|_| Problem::InvalidRequest)? {
                ParsedCredentialOffer::Reference(mut uri) => {
                    uri.zeroize();
                    Ok(ParsedHarnessOffer::Reference)
                }
                ParsedCredentialOffer::Inline(offer) => Ok(ParsedHarnessOffer::Inline(offer)),
            }
        }
        Err(_) => Err(Problem::InvalidRequest),
    }
}

pub(super) enum ParsedHarnessOffer {
    Inline(CredentialOffer),
    Reference,
}

// The generated session retains a redacted summary without the offer payload.
pub(super) fn summarize_offer(
    session_id: u64,
    offer: ParsedHarnessOffer,
    flow: Option<HolderHarnessFlowOutcome>,
) -> Result<pb::HolderHarnessOfferSession, Problem> {
    use pb::holder_harness_offer_session::Offer;
    let offer = match offer {
        ParsedHarnessOffer::Inline(mut offer) => {
            let count = u32::try_from(offer.credential_configuration_ids.len())
                .map_err(|_| Problem::ServerError)?;
            Offer::Inline(Box::new(pb::HolderHarnessInlineOfferSummary {
                credential_issuer: core::mem::take(&mut offer.credential_issuer).into(),
                credential_configuration_count: count,
                authorization_code_grant_present: offer
                    .grants
                    .as_ref()
                    .is_some_and(|grants| grants.authorization_code.is_some()),
                pre_authorized_code_grant_present: offer
                    .grants
                    .as_ref()
                    .is_some_and(|grants| grants.pre_authorized_code.is_some()),
            }))
        }
        ParsedHarnessOffer::Reference => Offer::Reference(Box::default()),
    };
    Ok(pb::HolderHarnessOfferSession {
        session_id: Some(session_id),
        offer: Some(offer),
        flow: flow.map(flow_outcome_to_proto).into(),
    })
}

pub(super) fn wallet_initiation_uri(
    mut request: pb::InitiateWalletRequest,
) -> Result<String, Problem> {
    let issuer = take_proto_text(&mut request.credential_issuer);
    let configuration = take_proto_text(&mut request.credential_configuration_id);
    let offer = CredentialOffer::authorization_code(issuer, vec![configuration], None)
        .map_err(|_| Problem::InvalidRequest)?;
    offer.to_uri().map_err(|_| Problem::InvalidRequest)
}

pub(super) fn decode_harness_request<M: OpenId4VciProtoJson>(body: &[u8]) -> Result<M, Problem> {
    let request = decode_proto(body).map_err(|_| Problem::InvalidRequest)?;
    let encoded = encode_proto(&request).map_err(|_| Problem::InvalidRequest)?;
    // Generated runners send deterministic framing. Reject repeated fields and
    // conflicting oneof members before either one can trigger a wallet flow.
    if encoded.as_slice() != body {
        return Err(Problem::InvalidRequest);
    }
    Ok(request)
}

fn take_proto_text(text: &mut GuardedText) -> String {
    core::mem::take(&mut *core::mem::take(text).into_zeroizing())
}

#[path = "tests/verify_holder_offer_redaction_tests.rs"]
#[cfg(test)]
mod verify_holder_offer_redaction_tests;
