// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Checks the v1 wire contract against a reference claim transcript.

use std::cell::Cell;

use openid4vci_issuer::{
    encode_immediate_response, CommonRootCredentialEncoder, CommonRootIssuanceRequestBinding,
    CommonRootIssuedCredential, IssuanceStatusEvidence, IssuerResult, IssuerStatus,
};
use openid4vci_types::{CredentialRequest, ReallyMeZkV1IssuanceRequest};
use reallyme_codec::base64url::base64url_to_bytes;
use reallyme_credential::DispatchCredentialIssuerSigner;
use reallyme_zk_api::{
    circuits::ZkCredentialHashAlgorithm, common_root::ZkCommonCredentialRootClaim,
};
use serde::Deserialize;

use crate::support::{
    common_root_claims_commitment, common_root_issue_input, compact_issuance_request,
    decode_wire_payload, encoding_error, first_compact_credential, issue_zk_material,
    issuer_status_verifier, p256_uncompressed, request, signed_active_status_list, CountingSigner,
    STATUS_TEST_FRESHNESS, STATUS_TEST_NOW,
};

const FIXTURE: &str = include_str!("../fixtures/formal/common-root-lineage-v1.json");
const LINEAGE_COMMITMENT: [u8; 32] = [0x44; 32];
const OPENING_COMMITMENT: [u8; 32] = [0x55; 32];
const APPROVED_CLAIM_SALT: [u8; 16] = [8; 16];

#[derive(Clone, Copy, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Lane {
    Sha256,
    Poseidon2,
}

impl Lane {
    const fn algorithm(self) -> ZkCredentialHashAlgorithm {
        match self {
            Self::Sha256 => ZkCredentialHashAlgorithm::Sha256,
            Self::Poseidon2 => ZkCredentialHashAlgorithm::Poseidon2,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Vector {
    case: String,
    lane: Lane,
    salted_lineage_digest: String,
    finished_lineage_leaf: String,
    root: String,
}

#[test]
fn common_root_wire_uses_the_reference_salted_digest_in_both_lanes() -> IssuerResult<()> {
    let vectors: Vec<Vector> = serde_json::from_str(FIXTURE).map_err(|_| encoding_error())?;
    assert_eq!(vectors.len(), 4);
    for lane in [Lane::Sha256, Lane::Poseidon2] {
        let cases: Vec<_> = vectors
            .iter()
            .filter(|vector| vector.lane == lane)
            .map(|vector| vector.case.as_str())
            .collect();
        assert_eq!(cases, ["university", "employer"]);
    }
    for vector in vectors {
        assert_wire_vector(&vector)?;
    }
    Ok(())
}

fn assert_wire_vector(vector: &Vector) -> IssuerResult<()> {
    let lane = vector.lane.algorithm();
    let digest = hash(&vector.salted_lineage_digest)?;
    let leaf = hash(&vector.finished_lineage_leaf)?;
    let root = hash(&vector.root)?;
    assert_ne!(digest, leaf, "{} {:?}", vector.case, vector.lane);

    let keys = issue_zk_material()?;
    let holder_key = p256_uncompressed(&keys.holder_public_key)?;
    let issue_input = common_root_issue_input(&keys);
    let issuer_key = issue_input.issuer_verification_key.clone();
    let delegate = DispatchCredentialIssuerSigner {
        private_key: &keys.issuer_private_key,
        verification_key: &issuer_key,
    };
    let signer = CountingSigner {
        delegate: &delegate,
        called: Cell::new(false),
    };
    let list = signed_active_status_list(&keys.issuer_private_key)?;
    let verifier = issuer_status_verifier(&keys);
    let status =
        IssuanceStatusEvidence::new(&list, &verifier, STATUS_TEST_NOW, STATUS_TEST_FRESHNESS);
    let claims = [ZkCommonCredentialRootClaim {
        name: "age",
        value: b"42",
        salt: &APPROVED_CLAIM_SALT,
    }];
    let issue = |candidate| {
        CommonRootIssuedCredential::issue_from_authorized_claims(
            common_root_issue_input(&keys),
            common_root_claims_commitment(lane, &root)?,
            &signer,
            &status,
            &holder_key,
            CommonRootIssuanceRequestBinding::new(
                LINEAGE_COMMITMENT,
                OPENING_COMMITMENT,
                candidate,
            )?,
            &claims,
        )
    };
    assert_eq!(
        issue(leaf).err().map(|error| error.status()),
        Some(IssuerStatus::EncodingFailed)
    );
    assert!(!signer.called.get(), "finished leaf reached the signer");
    let issued = issue(digest)?.into_issued_credential()?;
    assert!(signer.called.get());

    // Build the request with the golden bytes, independently of the response.
    let request = wire_request(&root, &holder_key, &digest)?;
    let response = encode_immediate_response(
        &request,
        &CommonRootCredentialEncoder::new(),
        &[issued],
        None,
    )?;
    let wire = decode_wire_payload(first_compact_credential(&response)?)?;
    assert_eq!(wire.version, 1);
    assert_eq!(
        wire.opaque_lineage_leaf.as_slice(),
        digest,
        "{} {:?}",
        vector.case,
        vector.lane
    );
    assert_eq!(
        wire.proof_binding
            .as_option()
            .ok_or_else(encoding_error)?
            .claims_root
            .as_slice(),
        root
    );
    Ok(())
}

fn wire_request(
    root: &[u8; 32],
    holder_key: &[u8],
    digest: &[u8; 32],
) -> IssuerResult<CredentialRequest> {
    let mut request = request();
    let compact = compact_issuance_request(
        root.to_vec(),
        holder_key.to_vec(),
        LINEAGE_COMMITMENT.to_vec(),
        OPENING_COMMITMENT.to_vec(),
        digest.to_vec(),
    )?;
    request.reallyme_zk_v1_issuance =
        Some(ReallyMeZkV1IssuanceRequest::new(compact).map_err(|_| encoding_error())?);
    let json = request.to_json().map_err(|_| encoding_error())?;
    CredentialRequest::parse_json(&json).map_err(|_| encoding_error())
}

fn hash(value: &str) -> IssuerResult<[u8; 32]> {
    base64url_to_bytes(value)
        .map_err(|_| encoding_error())?
        .try_into()
        .map_err(|_| encoding_error())
}
