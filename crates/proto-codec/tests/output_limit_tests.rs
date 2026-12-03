// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Output framing limits are enforced before returning allocated transports.

use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as pb;
use openid4vci_proto_codec::{
    encode_proto, proto_to_json, ProtoCodecError, MAX_OPENID4VCI_PROTO_JSON_BYTES,
    MAX_OPENID4VCI_PROTO_MESSAGE_BYTES,
};

#[test]
fn oversized_binary_output_is_rejected() {
    let proto = pb::CredentialRequest {
        selector: buffa::MessageField::some(pb::CredentialSelector {
            selector: Some(
                pb::credential_selector::Selector::CredentialConfigurationId(
                    "x".repeat(MAX_OPENID4VCI_PROTO_MESSAGE_BYTES).into(),
                ),
            ),
        }),
        proofs: Default::default(),
        credential_response_encryption: Default::default(),
        reallyme_zk_v1_issuance: Default::default(),
    };

    assert_eq!(encode_proto(&proto), Err(ProtoCodecError::PayloadTooLarge));
}

#[test]
fn oversized_proto_json_output_is_rejected() {
    let proto = pb::CredentialRequest {
        selector: buffa::MessageField::some(pb::CredentialSelector {
            selector: Some(
                pb::credential_selector::Selector::CredentialConfigurationId(
                    "x".repeat(MAX_OPENID4VCI_PROTO_JSON_BYTES).into(),
                ),
            ),
        }),
        proofs: Default::default(),
        credential_response_encryption: Default::default(),
        reallyme_zk_v1_issuance: Default::default(),
    };

    assert_eq!(proto_to_json(&proto), Err(ProtoCodecError::PayloadTooLarge));
}
