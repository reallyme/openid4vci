// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Credential Issuer Metadata protobuf conversions.

use std::collections::BTreeMap;
use std::mem;

use buffa::EnumValue;
use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as pb;
use openid4vci_types as types;

use super::convert_messages::{
    insert_unique, json_to_vec, map_wire, option_from_message_field, optional_json_bytes,
    optional_map, optional_string, optional_u64, optional_vec, ProtoError, ProtoResult,
};
use super::convert_values::{credential_format_from_proto, credential_format_to_proto};
use super::take_guarded::{guard_texts, take_messages, take_text, take_texts};

/// Converts validated Credential Issuer Metadata into protobuf.
pub fn issuer_metadata_to_proto(value: &types::IssuerMetadata) -> ProtoResult<pb::IssuerMetadata> {
    map_wire(value.validate())?;
    Ok(pb::IssuerMetadata {
        credential_issuer: value.credential_issuer.clone().into(),
        authorization_servers: guard_texts(
            value.authorization_servers.as_deref().unwrap_or_default(),
        ),
        credential_endpoint: value.credential_endpoint.clone().into(),
        nonce_endpoint: value.nonce_endpoint.clone().unwrap_or_default().into(),
        deferred_credential_endpoint: value
            .deferred_credential_endpoint
            .clone()
            .unwrap_or_default()
            .into(),
        notification_endpoint: value
            .notification_endpoint
            .clone()
            .unwrap_or_default()
            .into(),
        credential_request_encryption: value
            .credential_request_encryption
            .as_ref()
            .map(credential_request_encryption_metadata_to_proto)
            .transpose()?
            .into(),
        credential_response_encryption: value
            .credential_response_encryption
            .as_ref()
            .map(credential_response_encryption_metadata_to_proto)
            .into(),
        credential_configurations_supported: value
            .credential_configurations_supported
            .iter()
            .map(|(id, configuration)| {
                credential_configuration_to_proto(configuration).map(|proto| {
                    pb::CredentialConfigurationEntry {
                        credential_configuration_id: id.clone().into(),
                        configuration: proto.into(),
                    }
                })
            })
            .collect::<ProtoResult<_>>()?,
        preferred_client_status_period: value.preferred_client_status_period.unwrap_or_default(),
        batch_credential_issuance: value
            .batch_credential_issuance
            .map(|batch| pb::BatchCredentialIssuance {
                batch_size: batch.batch_size,
            })
            .into(),
        display: value
            .display
            .as_ref()
            .map(|entries| entries.iter().map(issuer_display_to_proto).collect())
            .unwrap_or_default(),
        issuer_info: value
            .issuer_info
            .as_ref()
            .map(|entries| {
                entries
                    .iter()
                    .map(issuer_information_to_proto)
                    .collect::<ProtoResult<Vec<_>>>()
            })
            .transpose()?
            .unwrap_or_default()
            .into(),
    })
}

/// Converts protobuf Credential Issuer Metadata into OpenID4VCI.
pub fn issuer_metadata_from_proto(
    mut value: pb::IssuerMetadata,
) -> ProtoResult<types::IssuerMetadata> {
    let credential_configurations_supported =
        take_messages(&mut value.credential_configurations_supported)
            .into_iter()
            .try_fold(BTreeMap::new(), |mut configurations, mut entry| {
                let id = take_text(&mut entry.credential_configuration_id);
                let configuration = option_from_message_field(mem::take(&mut entry.configuration))
                    .ok_or(ProtoError::MissingRequiredField)
                    .and_then(credential_configuration_from_proto)?;
                insert_unique(&mut configurations, id, configuration)?;
                Ok(configurations)
            })?;
    let metadata = types::IssuerMetadata {
        credential_issuer: take_text(&mut value.credential_issuer),
        authorization_servers: optional_vec(take_texts(&mut value.authorization_servers)),
        credential_endpoint: take_text(&mut value.credential_endpoint),
        nonce_endpoint: optional_string(mem::take(&mut value.nonce_endpoint)),
        deferred_credential_endpoint: optional_string(mem::take(
            &mut value.deferred_credential_endpoint,
        )),
        notification_endpoint: optional_string(mem::take(&mut value.notification_endpoint)),
        preferred_client_status_period: optional_u64(value.preferred_client_status_period),
        credential_request_encryption: option_from_message_field(mem::take(
            &mut value.credential_request_encryption,
        ))
        .map(credential_request_encryption_metadata_from_proto)
        .transpose()?,
        credential_response_encryption: option_from_message_field(mem::take(
            &mut value.credential_response_encryption,
        ))
        .map(credential_response_encryption_metadata_from_proto)
        .transpose()?,
        batch_credential_issuance: option_from_message_field(mem::take(
            &mut value.batch_credential_issuance,
        ))
        .map(|batch| types::BatchCredentialIssuance {
            batch_size: batch.batch_size,
        }),
        display: optional_vec(take_messages(&mut value.display))
            .map(|entries| {
                entries
                    .into_iter()
                    .map(issuer_display_from_proto)
                    .collect::<ProtoResult<Vec<_>>>()
            })
            .transpose()?,
        issuer_info: optional_vec(take_messages(&mut value.issuer_info))
            .map(|entries| {
                entries
                    .into_iter()
                    .map(issuer_information_from_proto)
                    .collect::<ProtoResult<Vec<_>>>()
            })
            .transpose()?,
        credential_configurations_supported,
    };
    map_wire(metadata.validate())?;
    Ok(metadata)
}

fn issuer_display_to_proto(value: &types::IssuerDisplay) -> pb::IssuerDisplay {
    pb::IssuerDisplay {
        name: value.name.clone().unwrap_or_default().into(),
        locale: value.locale.clone().unwrap_or_default().into(),
        logo: value.logo.as_ref().map(issuer_logo_to_proto).into(),
    }
}

fn issuer_display_from_proto(mut value: pb::IssuerDisplay) -> ProtoResult<types::IssuerDisplay> {
    Ok(types::IssuerDisplay {
        name: optional_string(mem::take(&mut value.name)),
        locale: optional_string(mem::take(&mut value.locale)),
        logo: option_from_message_field(mem::take(&mut value.logo)).map(|mut logo| {
            types::IssuerLogo {
                uri: take_text(&mut logo.uri),
                alt_text: optional_string(mem::take(&mut logo.alt_text)),
            }
        }),
    })
}

fn issuer_logo_to_proto(value: &types::IssuerLogo) -> pb::IssuerLogo {
    pb::IssuerLogo {
        uri: value.uri.clone().into(),
        alt_text: value.alt_text.clone().unwrap_or_default().into(),
    }
}

fn issuer_information_to_proto(
    value: &types::IssuerInformation,
) -> ProtoResult<pb::IssuerInformation> {
    Ok(pb::IssuerInformation {
        format: value.format.clone().into(),
        data_json: json_to_vec(&value.data)?.into(),
    })
}

fn issuer_information_from_proto(
    mut value: pb::IssuerInformation,
) -> ProtoResult<types::IssuerInformation> {
    Ok(types::IssuerInformation {
        format: take_text(&mut value.format),
        data: optional_json_bytes(&value.data_json)?.ok_or(ProtoError::MissingRequiredField)?,
    })
}

fn credential_configuration_to_proto(
    value: &types::CredentialConfiguration,
) -> ProtoResult<pb::CredentialConfiguration> {
    Ok(pb::CredentialConfiguration {
        format: EnumValue::from(credential_format_to_proto(&value.format)),
        scope: value.scope.clone().unwrap_or_default().into(),
        cryptographic_binding_methods_supported: guard_texts(
            value
                .cryptographic_binding_methods_supported
                .as_deref()
                .unwrap_or_default(),
        ),
        credential_signing_alg_values_supported: value
            .credential_signing_alg_values_supported
            .clone()
            .unwrap_or_default()
            .iter()
            .map(credential_signing_alg_to_proto)
            .collect(),
        proof_types_supported: value
            .proof_types_supported
            .as_ref()
            .map(|proof_types| {
                proof_types
                    .iter()
                    .map(|(id, proof_type)| pb::ProofTypeMetadataEntry {
                        proof_type: id.clone().into(),
                        metadata: proof_type_metadata_to_proto(proof_type).into(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        credential_metadata_json: value
            .credential_metadata
            .as_ref()
            .map(json_to_vec)
            .transpose()?
            .unwrap_or_default()
            .into(),
        claims_json: Default::default(),
        vct: value.vct.clone().unwrap_or_default().into(),
        doctype: value.doctype.clone().unwrap_or_default().into(),
    })
}

fn credential_configuration_from_proto(
    mut value: pb::CredentialConfiguration,
) -> ProtoResult<types::CredentialConfiguration> {
    let credential_metadata = if value.credential_metadata_json.is_empty() {
        optional_json_bytes(&value.claims_json)?
    } else {
        optional_json_bytes(&value.credential_metadata_json)?
    };
    let configuration = types::CredentialConfiguration {
        format: credential_format_from_proto(
            value.format.as_known().ok_or(ProtoError::InvalidEnum)?,
        )?,
        scope: optional_string(mem::take(&mut value.scope)),
        cryptographic_binding_methods_supported: optional_vec(take_texts(
            &mut value.cryptographic_binding_methods_supported,
        )),
        credential_signing_alg_values_supported: optional_vec(
            take_messages(&mut value.credential_signing_alg_values_supported)
                .into_iter()
                .map(credential_signing_alg_from_proto)
                .collect::<ProtoResult<Vec<_>>>()?,
        ),
        proof_types_supported: optional_map(
            take_messages(&mut value.proof_types_supported)
                .into_iter()
                .try_fold(BTreeMap::new(), |mut proof_types, mut entry| {
                    let id = take_text(&mut entry.proof_type);
                    let proof_type = option_from_message_field(mem::take(&mut entry.metadata))
                        .ok_or(ProtoError::MissingRequiredField)
                        .and_then(proof_type_metadata_from_proto)?;
                    insert_unique(&mut proof_types, id, proof_type)?;
                    Ok(proof_types)
                })?,
        ),
        vct: optional_string(mem::take(&mut value.vct)),
        doctype: optional_string(mem::take(&mut value.doctype)),
        credential_metadata,
    };
    map_wire(configuration.validate())?;
    Ok(configuration)
}

fn credential_signing_alg_to_proto(
    value: &types::CredentialSigningAlg,
) -> pb::CredentialSigningAlg {
    let value = match value {
        types::CredentialSigningAlg::Named(name) => {
            pb::credential_signing_alg::Value::Named(name.clone().into())
        }
        types::CredentialSigningAlg::Cose(cose) => pb::credential_signing_alg::Value::Cose(*cose),
    };
    pb::CredentialSigningAlg { value: Some(value) }
}

fn credential_signing_alg_from_proto(
    mut value: pb::CredentialSigningAlg,
) -> ProtoResult<types::CredentialSigningAlg> {
    match &mut value.value {
        Some(pb::credential_signing_alg::Value::Named(name)) => {
            let alg = types::CredentialSigningAlg::Named(take_text(name));
            map_wire(alg.validate())?;
            Ok(alg)
        }
        Some(pb::credential_signing_alg::Value::Cose(cose)) => {
            Ok(types::CredentialSigningAlg::Cose(*cose))
        }
        None => Err(ProtoError::MissingRequiredField),
    }
}

fn proof_type_metadata_to_proto(value: &types::ProofTypeMetadata) -> pb::ProofTypeMetadata {
    pb::ProofTypeMetadata {
        proof_signing_alg_values_supported: guard_texts(&value.proof_signing_alg_values_supported),
        key_attestations_required: value
            .key_attestations_required
            .as_ref()
            .map(key_attestations_required_to_proto)
            .into(),
    }
}

fn proof_type_metadata_from_proto(
    mut value: pb::ProofTypeMetadata,
) -> ProtoResult<types::ProofTypeMetadata> {
    let metadata = types::ProofTypeMetadata {
        proof_signing_alg_values_supported: take_texts(
            &mut value.proof_signing_alg_values_supported,
        ),
        key_attestations_required: option_from_message_field(mem::take(
            &mut value.key_attestations_required,
        ))
        .map(key_attestations_required_from_proto)
        .transpose()?,
    };
    map_wire(metadata.validate())?;
    Ok(metadata)
}

fn key_attestations_required_to_proto(
    value: &types::KeyAttestationsRequired,
) -> pb::KeyAttestationsRequired {
    pb::KeyAttestationsRequired {
        key_storage: guard_texts(value.key_storage.as_deref().unwrap_or_default()),
        user_authentication: guard_texts(value.user_authentication.as_deref().unwrap_or_default()),
        preferred_key_storage_status_period: value
            .preferred_key_storage_status_period
            .unwrap_or_default(),
    }
}

fn key_attestations_required_from_proto(
    mut value: pb::KeyAttestationsRequired,
) -> ProtoResult<types::KeyAttestationsRequired> {
    let required = types::KeyAttestationsRequired {
        key_storage: optional_vec(take_texts(&mut value.key_storage)),
        user_authentication: optional_vec(take_texts(&mut value.user_authentication)),
        preferred_key_storage_status_period: optional_u64(
            value.preferred_key_storage_status_period,
        ),
    };
    map_wire(required.validate())?;
    Ok(required)
}

fn credential_request_encryption_metadata_to_proto(
    value: &types::CredentialRequestEncryptionMetadata,
) -> ProtoResult<pb::CredentialRequestEncryptionMetadata> {
    Ok(pb::CredentialRequestEncryptionMetadata {
        alg_values_supported: guard_texts(
            value.alg_values_supported.as_deref().unwrap_or_default(),
        ),
        enc_values_supported: guard_texts(&value.enc_values_supported),
        encryption_required: value.encryption_required,
        jwks_json: json_to_vec(&value.jwks)?.into(),
        zip_values_supported: guard_texts(
            value.zip_values_supported.as_deref().unwrap_or_default(),
        ),
    })
}

fn credential_request_encryption_metadata_from_proto(
    mut value: pb::CredentialRequestEncryptionMetadata,
) -> ProtoResult<types::CredentialRequestEncryptionMetadata> {
    let metadata = types::CredentialRequestEncryptionMetadata {
        alg_values_supported: optional_vec(take_texts(&mut value.alg_values_supported)),
        enc_values_supported: take_texts(&mut value.enc_values_supported),
        jwks: types::PublicJwkSet::try_from(crate::json::deserialize_value(&value.jwks_json)?)
            .map_err(|_| ProtoError::InvalidWireValue)?,
        zip_values_supported: optional_vec(take_texts(&mut value.zip_values_supported)),
        encryption_required: value.encryption_required,
    };
    map_wire(metadata.validate())?;
    Ok(metadata)
}

fn credential_response_encryption_metadata_to_proto(
    value: &types::CredentialResponseEncryptionMetadata,
) -> pb::CredentialResponseEncryptionMetadata {
    pb::CredentialResponseEncryptionMetadata {
        alg_values_supported: guard_texts(
            value.alg_values_supported.as_deref().unwrap_or_default(),
        ),
        enc_values_supported: guard_texts(
            value.enc_values_supported.as_deref().unwrap_or_default(),
        ),
        encryption_required: value.encryption_required,
        zip_values_supported: guard_texts(
            value.zip_values_supported.as_deref().unwrap_or_default(),
        ),
    }
}

fn credential_response_encryption_metadata_from_proto(
    mut value: pb::CredentialResponseEncryptionMetadata,
) -> ProtoResult<types::CredentialResponseEncryptionMetadata> {
    let metadata = types::CredentialResponseEncryptionMetadata {
        alg_values_supported: optional_vec(take_texts(&mut value.alg_values_supported)),
        enc_values_supported: optional_vec(take_texts(&mut value.enc_values_supported)),
        zip_values_supported: optional_vec(take_texts(&mut value.zip_values_supported)),
        encryption_required: value.encryption_required,
    };
    map_wire(metadata.validate())?;
    Ok(metadata)
}
