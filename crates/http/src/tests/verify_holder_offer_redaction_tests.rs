// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as pb;
use pb::holder_harness_offer_session::Offer;

#[test]
fn status_debug_redacts_inline_and_reference_identifiers() {
    let inline = pb::HolderHarnessOfferSession {
        session_id: Some(1),
        offer: Some(Offer::Inline(Box::new(
            pb::HolderHarnessInlineOfferSummary {
                credential_issuer: "https://issuer.example/secret-tenant".into(),
                credential_configuration_count: 1,
                authorization_code_grant_present: true,
                pre_authorized_code_grant_present: false,
            },
        ))),
        flow: Default::default(),
    };
    let reference = pb::HolderHarnessOfferSession {
        session_id: Some(2),
        offer: Some(Offer::Reference(Box::default())),
        flow: Default::default(),
    };

    let inline_debug = format!("{inline:?}");
    let reference_debug = format!("{reference:?}");
    assert!(!inline_debug.contains("secret-tenant"));
    assert!(!reference_debug.contains("secret-code"));
}
