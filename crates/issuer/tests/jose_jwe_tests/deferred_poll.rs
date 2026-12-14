// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deferred polls with authenticated request transport and actual JWE responses.

use std::cell::Cell;
use std::collections::BTreeMap;

use openid4vci_issuer::{
    decrypt_credential_request_json, handle_deferred_credential_request_body,
    CredentialEndpointConfig, CredentialRequestProfile, CredentialResponseBody,
    DeferredCredentialRequestInput, DeferredIssuance, DeferredIssuer, DeferredResolution,
    DeferredStore, InMemoryDeferredStore, IssuanceAuthorization, IssuanceOutcome, IssuedCredential,
    PassThroughCredentialEncoder,
};
use openid4vci_types::{
    CredentialFormat, CredentialResponseEncryptionMetadata, DeferredCredentialRequest,
};
use zeroize::Zeroizing;

use super::{
    decrypt_compact_jwe_json, encrypt_request_for_issuer, p256_public_jwk, private_scalar,
    CompactJwePolicy, CredentialRequest, CredentialResponse, CredentialResponseEncryption,
    IssuerError, IssuerResult, IssuerStatus, JoseJweCredentialRequestDecryptor,
    JoseJweCredentialResponseEncryptor, JoseJwePrivateKey, P256EcdhEsJweKeyResolver, PublicJwk,
    Value,
};

const TRANSACTION: &str = "transaction-1";
const OTHER_TRANSACTION: &str = "different-transaction";
const CONFIGURATION: &str = "pid";
const ISSUER_KEY_ID: &str = "issuer-key-1";
const POLL_INTERVAL_SECONDS: u64 = 1;
const NOW: u64 = 1_700_000_000;
const EXPIRY: u64 = 1_700_000_060;

#[test]
fn deferred_jwe_uses_each_polls_key_and_rejects_invalid_polls_before_resolution() -> IssuerResult<()>
{
    let (issuer_public, issuer_private) = keypair(3)?;
    let (earlier_public, earlier_private) = keypair(5)?;
    let (current_public, current_private) = keypair(7)?;
    let decryptor = JoseJweCredentialRequestDecryptor::new(JoseJwePrivateKey::p256(
        issuer_private.to_vec(),
        Some(ISSUER_KEY_ID.to_owned()),
    )?);
    let encryptor = JoseJweCredentialResponseEncryptor::new();
    let config = config();
    let authorization =
        IssuanceAuthorization::new(CONFIGURATION.to_owned(), "subject".to_owned(), [1; 32])?;
    let earlier = response_encryption(&earlier_public)?;
    let current = response_encryption(&current_public)?;
    let store = InMemoryDeferredStore::new();
    store.put(
        TRANSACTION,
        DeferredIssuance::new(
            CredentialRequest {
                credential_configuration_id: Some(CONFIGURATION.to_owned()),
                credential_identifier: None,
                proofs: None,
                credential_response_encryption: Some(earlier.clone()),
                reallyme_zk_v1_issuance: None,
            },
            vec![IssuedCredential::new(
                CredentialFormat::SdJwtVc,
                Value::String("credential".to_owned()),
            )?],
        )?,
        NOW,
        EXPIRY,
    )?;
    let resolver = DeferredFixture {
        store: &store,
        pending_transaction_id: Cell::new(Some(TRANSACTION)),
        calls: Cell::new(0),
    };
    let poll = |encryption| {
        let input = encrypted_poll(encryption, &issuer_public, &decryptor)?;
        handle_deferred_credential_request_body(
            &authorization,
            &input,
            &config,
            &resolver,
            &encryptor,
        )
    };
    let pending = decode_poll(poll(earlier)?, true, &earlier_private, &current_private)?;
    assert_eq!(pending.transaction_id.as_deref(), Some(TRANSACTION));
    assert_eq!(pending.interval, Some(POLL_INTERVAL_SECONDS));
    assert!(pending.credentials.is_none());
    assert!(pending.notification_id.is_none());
    assert_eq!(resolver.calls.get(), 1);
    resolver.pending_transaction_id.set(None);

    let mut unadvertised = current.clone();
    unadvertised.enc = "A256GCM".to_owned();
    let mut invalid_key = current.clone();
    invalid_key.jwk = off_curve_jwk(&current)?;
    for parameters in [unadvertised, invalid_key] {
        assert_eq!(
            poll(parameters).err().map(|error| error.status()),
            Some(IssuerStatus::InvalidEncryptionParameters)
        );
        assert_eq!(resolver.calls.get(), 1);
    }

    let ready = decode_poll(poll(current)?, false, &current_private, &earlier_private)?;
    assert_eq!(ready.credentials.as_ref().map(Vec::len), Some(1));
    assert_eq!(resolver.calls.get(), 2);
    Ok(())
}

#[test]
fn encrypted_deferred_poll_rejects_mismatched_pending_transaction_id() -> IssuerResult<()> {
    let (issuer_public, issuer_private) = keypair(3)?;
    let (wallet_public, _) = keypair(7)?;
    let decryptor = JoseJweCredentialRequestDecryptor::new(JoseJwePrivateKey::p256(
        issuer_private.to_vec(),
        Some(ISSUER_KEY_ID.to_owned()),
    )?);
    let input = encrypted_poll(
        response_encryption(&wallet_public)?,
        &issuer_public,
        &decryptor,
    )?;
    let authorization =
        IssuanceAuthorization::new(CONFIGURATION.to_owned(), "subject".to_owned(), [1; 32])?;
    let store = InMemoryDeferredStore::new();
    let resolver = DeferredFixture {
        store: &store,
        pending_transaction_id: Cell::new(Some(OTHER_TRANSACTION)),
        calls: Cell::new(0),
    };
    let result = handle_deferred_credential_request_body(
        &authorization,
        &input,
        &config(),
        &resolver,
        &JoseJweCredentialResponseEncryptor::new(),
    );
    assert_eq!(
        result.err().map(|error| error.status()),
        Some(IssuerStatus::EncodingFailed)
    );
    assert_eq!(resolver.calls.get(), 1);
    Ok(())
}

fn keypair(last_byte: u8) -> IssuerResult<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let scalar = Zeroizing::new(private_scalar(last_byte));
    reallyme_crypto::p256::generate_p256_keypair_from_secret_key(&scalar)
        .map(|(public, private)| (public.to_vec(), Zeroizing::new(private.to_vec())))
        .map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))
}

fn response_encryption(public_key: &[u8]) -> IssuerResult<CredentialResponseEncryption> {
    Ok(CredentialResponseEncryption {
        jwk: p256_public_jwk(public_key, None)?,
        enc: "A128GCM".to_owned(),
        zip: None,
    })
}

fn off_curve_jwk(encryption: &CredentialResponseEncryption) -> IssuerResult<PublicJwk> {
    let mut jwk = encryption.jwk.as_value().clone();
    // Zero coordinates retain valid JSON and base64url shape but fail EC
    // point validation in the concrete response encryption provider.
    const ZERO_COORDINATE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    jwk["x"] = Value::String(ZERO_COORDINATE.to_owned());
    jwk["y"] = Value::String(ZERO_COORDINATE.to_owned());
    PublicJwk::new(jwk).map_err(|_| IssuerError::new(IssuerStatus::InvalidEncryptionParameters))
}

fn encrypted_poll(
    encryption: CredentialResponseEncryption,
    issuer_public: &[u8],
    decryptor: &JoseJweCredentialRequestDecryptor,
) -> IssuerResult<DeferredCredentialRequestInput> {
    let request = DeferredCredentialRequest {
        transaction_id: TRANSACTION.to_owned(),
        credential_response_encryption: Some(encryption),
    };
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&request).map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))?,
    );
    let compact = encrypt_request_for_issuer(&plaintext, issuer_public, ISSUER_KEY_ID)?;
    decrypt_credential_request_json(decryptor, &compact)?.parse_deferred_credential_request()
}

fn decode_poll(
    body: CredentialResponseBody,
    expected_pending: bool,
    current_private: &[u8],
    other_private: &[u8],
) -> IssuerResult<CredentialResponse> {
    let CredentialResponseBody::Jwt {
        encrypted,
        deferred,
    } = body
    else {
        return Err(IssuerError::new(IssuerStatus::EncodingFailed));
    };
    assert_eq!(deferred, expected_pending);
    let policy = CompactJwePolicy::openid4vp_direct_post_jwt();
    assert!(decrypt_compact_jwe_json::<CredentialResponse>(
        encrypted.as_str(),
        &policy,
        &P256EcdhEsJweKeyResolver::new(other_private),
    )
    .is_err());
    decrypt_compact_jwe_json(
        encrypted.as_str(),
        &policy,
        &P256EcdhEsJweKeyResolver::new(current_private),
    )
    .map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))
}

fn config() -> CredentialEndpointConfig {
    CredentialEndpointConfig {
        credential_issuer: "https://issuer.example".to_owned(),
        proof_required: false,
        accepted_proof_algorithms: Vec::new(),
        accepted_attestation_proof_algorithms: Vec::new(),
        key_attestation_required: false,
        key_attestation_policy: None,
        key_attestation_local_policy: None,
        proof_type_policies: BTreeMap::new(),
        max_batch_size: None,
        response_encryption_required: true,
        response_encryption_metadata: Some(CredentialResponseEncryptionMetadata {
            alg_values_supported: Some(vec!["ECDH-ES".to_owned()]),
            enc_values_supported: Some(vec!["A128GCM".to_owned()]),
            zip_values_supported: None,
            encryption_required: true,
        }),
        nonce_required: false,
        request_encryption_required: true,
        credential_request_profile: CredentialRequestProfile::OpenId4Vci,
    }
}

struct DeferredFixture<'a> {
    store: &'a dyn DeferredStore,
    pending_transaction_id: Cell<Option<&'static str>>,
    calls: Cell<u32>,
}

impl DeferredIssuer for DeferredFixture<'_> {
    fn resolve_deferred(
        &self,
        _authorization: &IssuanceAuthorization,
        transaction_id: &str,
    ) -> IssuerResult<DeferredResolution> {
        let calls = self
            .calls
            .get()
            .checked_add(1)
            .ok_or(IssuerError::new(IssuerStatus::StorageUnavailable))?;
        self.calls.set(calls);
        if let Some(pending_transaction_id) = self.pending_transaction_id.get() {
            let response = CredentialResponse::deferred(
                pending_transaction_id.to_owned(),
                POLL_INTERVAL_SECONDS,
            )
            .map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))?;
            return Ok(DeferredResolution::new(IssuanceOutcome::Deferred(response)));
        }
        let response = self.store.take(transaction_id, NOW)?.encode_response(
            &PassThroughCredentialEncoder::new(CredentialFormat::SdJwtVc),
            None,
        )?;
        Ok(DeferredResolution::new(IssuanceOutcome::Immediate(
            response,
        )))
    }
}
