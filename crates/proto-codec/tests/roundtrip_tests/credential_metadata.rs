// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Credential metadata validation through the binary and ProtoJSON codecs.

use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as pb;
use openid4vci_proto_codec::convert::{issuer_metadata_from_proto, ProtoError};
use openid4vci_proto_codec::{decode_proto, encode_proto, json_to_proto, proto_to_json};
use serde_json::json;

use super::{
    minimal_proto_configuration, minimal_proto_issuer_metadata, proto_configuration_entry,
    TestError,
};

#[test]
fn credential_metadata_claims_survive_binary_and_protojson_in_source_order() -> Result<(), TestError>
{
    let original = json!({
        "claims": [
            {"path": ["second"], "mandatory": true},
            {"path": ["first"], "display": [{"name": "Field", "locale": "en-GB"}]}
        ],
        "profile_extension": {"display_version": 2},
    });
    let mut configuration = minimal_proto_configuration();
    configuration.credential_metadata_json = serde_json::to_vec(&original)
        .map_err(|_| TestError::UnexpectedValue)?
        .into();
    let mut proto = minimal_proto_issuer_metadata();
    proto
        .credential_configurations_supported
        .push(proto_configuration_entry("example", configuration));

    let from_binary: pb::IssuerMetadata = decode_proto(&encode_proto(&proto)?)?;
    let from_json: pb::IssuerMetadata = json_to_proto(&proto_to_json(&proto)?)?;
    for metadata in [from_binary, from_json] {
        let domain = issuer_metadata_from_proto(metadata)?;
        assert_eq!(
            domain.credential_configurations_supported["example"]
                .credential_metadata
                .as_ref(),
            Some(&original)
        );
    }
    Ok(())
}

#[test]
fn credential_metadata_rejects_conflicting_claim_paths_in_binary_and_protojson(
) -> Result<(), TestError> {
    let mut configuration = minimal_proto_configuration();
    configuration.credential_metadata_json =
        br#"{"claims":[{"path":["items",null]},{"path":["items",0]}]}"#
            .to_vec()
            .into();
    let mut proto = minimal_proto_issuer_metadata();
    proto
        .credential_configurations_supported
        .push(proto_configuration_entry("example", configuration));

    let from_binary: pb::IssuerMetadata = decode_proto(&encode_proto(&proto)?)?;
    let from_json: pb::IssuerMetadata = json_to_proto(&proto_to_json(&proto)?)?;
    for metadata in [from_binary, from_json] {
        assert_eq!(
            issuer_metadata_from_proto(metadata),
            Err(ProtoError::InvalidWireValue)
        );
    }
    Ok(())
}
