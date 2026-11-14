// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Authenticated encryption of ready responses and opaque lookup keys.

use openid4vci_issuer::{IssuanceAuthorization, IssuerResult, IssuerStatus};
use openid4vci_types::{CredentialResponse, MAX_CREDENTIAL_RESPONSE_JSON_BYTES};
use reallyme_crypto::chacha20_poly1305::{
    decrypt_xchacha20_poly1305_zeroizing, encrypt_xchacha20_poly1305, ChaCha20Poly1305Key,
    CiphertextWithTag, XChaCha20Poly1305DecryptRequest, XChaCha20Poly1305EncryptRequest,
    XChaCha20Poly1305Nonce, CHACHA20_POLY1305_TAG_LENGTH, XCHACHA20_POLY1305_NONCE_LENGTH,
};
use reallyme_crypto::core::RngOutputKind;
use reallyme_crypto::csprng::{generate_bytes, OsSecureRandom};
use reallyme_crypto::hmac::{authenticate, HmacKey};
use reallyme_crypto::sha2::digest;
use reallyme_crypto::MacAlgorithm;
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::store_transaction::{invalid_transaction, storage_unavailable};

const KEY_BYTES: usize = 32;
const OPAQUE_ID_LENGTH: usize = 43;
const MAX_CONFIGURATION_BYTES: usize = 4_096;
const OWNER_DOMAIN: &[u8] = b"openid4vci/deferred-owner/v1\0";
const PAYLOAD_DOMAIN: &[u8] = b"openid4vci/deferred-response/v1\0";
const ENCRYPTION_KEY_LABEL: &[u8] = b"openid4vci/deferred/encryption-key/v1";
const KEY_DERIVATION_LABEL: &[u8] = b"openid4vci/deferred/lookup-key/v1";
const KEY_CHECK_LABEL: &[u8] = b"openid4vci/deferred/key-check/v1";

pub(crate) struct ResponseProtection {
    encryption_key: ChaCha20Poly1305Key,
    lookup_key: HmacKey,
}

#[derive(zeroize::ZeroizeOnDrop)]
pub(crate) struct RowBinding {
    pub(crate) transaction: [u8; KEY_BYTES],
    pub(crate) owner: [u8; KEY_BYTES],
}

pub(crate) struct SealedResponse {
    pub(crate) nonce: XChaCha20Poly1305Nonce,
    pub(crate) ciphertext: CiphertextWithTag,
}

impl ResponseProtection {
    pub(crate) fn new(secret: &SecretBox<[u8; KEY_BYTES]>) -> IssuerResult<Self> {
        let secret = secret.expose_secret();
        let derivation_key = HmacKey::from_slice(secret).map_err(storage_unavailable)?;
        let encryption_tag = authenticate(
            MacAlgorithm::HmacSha256,
            &derivation_key,
            ENCRYPTION_KEY_LABEL,
        )
        .map_err(storage_unavailable)?;
        let encryption_key = ChaCha20Poly1305Key::from_slice(encryption_tag.as_bytes())
            .map_err(storage_unavailable)?;
        let lookup_tag = authenticate(
            MacAlgorithm::HmacSha256,
            &derivation_key,
            KEY_DERIVATION_LABEL,
        )
        .map_err(storage_unavailable)?;
        let lookup_key = HmacKey::from_slice(lookup_tag.as_bytes()).map_err(storage_unavailable)?;
        Ok(Self {
            encryption_key,
            lookup_key,
        })
    }

    pub(crate) fn key_check(&self) -> IssuerResult<Zeroizing<[u8; KEY_BYTES]>> {
        let check = authenticate(MacAlgorithm::HmacSha256, &self.lookup_key, KEY_CHECK_LABEL)
            .map_err(storage_unavailable)?;
        let bytes = <[u8; KEY_BYTES]>::try_from(check.as_bytes()).map_err(storage_unavailable)?;
        Ok(Zeroizing::new(bytes))
    }

    pub(crate) fn bind(
        &self,
        transaction_id: &str,
        authorization: &IssuanceAuthorization,
    ) -> IssuerResult<RowBinding> {
        if transaction_id.len() != OPAQUE_ID_LENGTH
            || !transaction_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(invalid_transaction());
        }
        let grant = authorization.grant_id().ok_or_else(invalid_transaction)?;
        let configuration = authorization.credential_configuration_id().as_bytes();
        if configuration.len() > MAX_CONFIGURATION_BYTES {
            return Err(invalid_transaction());
        }
        // The grant is fixed width and the configuration is the final field.
        // Layout and domain separation make distinct authorization tuples unambiguous.
        let mut context = Zeroizing::new(Vec::new());
        context.extend_from_slice(OWNER_DOMAIN);
        context.extend_from_slice(grant.as_bytes());
        context.extend_from_slice(configuration);
        let owner = authenticate(MacAlgorithm::HmacSha256, &self.lookup_key, &context)
            .map_err(storage_unavailable)?;
        Ok(RowBinding {
            transaction: *digest(transaction_id.as_bytes()).as_bytes(),
            owner: <[u8; KEY_BYTES]>::try_from(owner.as_bytes()).map_err(storage_unavailable)?,
        })
    }

    pub(crate) fn seal(
        &self,
        response: &CredentialResponse,
        binding: &RowBinding,
        expiry_unix_ms: i64,
    ) -> IssuerResult<SealedResponse> {
        if response.transaction_id.is_some() {
            return Err(invalid_transaction());
        }
        let plaintext = Zeroizing::new(
            response
                .to_json()
                .map_err(|_| openid4vci_issuer::IssuerError::new(IssuerStatus::EncodingFailed))?,
        );
        let random = generate_bytes::<XCHACHA20_POLY1305_NONCE_LENGTH>(
            &mut OsSecureRandom,
            RngOutputKind::Generic,
        )
        .map_err(storage_unavailable)?;
        let nonce =
            XChaCha20Poly1305Nonce::from_slice(random.as_bytes()).map_err(storage_unavailable)?;
        let ciphertext = encrypt_xchacha20_poly1305(&XChaCha20Poly1305EncryptRequest {
            key: &self.encryption_key,
            nonce,
            aad: &binding.aad(expiry_unix_ms),
            plaintext: plaintext.as_bytes(),
        })
        .map_err(storage_unavailable)?;
        Ok(SealedResponse { nonce, ciphertext })
    }

    pub(crate) fn open(
        &self,
        nonce: &[u8],
        ciphertext: Vec<u8>,
        binding: &RowBinding,
        expiry_unix_ms: i64,
    ) -> IssuerResult<CredentialResponse> {
        let size = ciphertext
            .len()
            .checked_sub(CHACHA20_POLY1305_TAG_LENGTH)
            .ok_or_else(|| storage_unavailable(()))?;
        if size > MAX_CREDENTIAL_RESPONSE_JSON_BYTES {
            return Err(storage_unavailable(()));
        }
        let nonce = XChaCha20Poly1305Nonce::from_slice(nonce).map_err(storage_unavailable)?;
        let ciphertext = CiphertextWithTag::from_vec(ciphertext).map_err(storage_unavailable)?;
        let plaintext = decrypt_xchacha20_poly1305_zeroizing(&XChaCha20Poly1305DecryptRequest {
            key: &self.encryption_key,
            nonce,
            aad: &binding.aad(expiry_unix_ms),
            ciphertext: &ciphertext,
        })
        .map_err(storage_unavailable)?;
        let plaintext = core::str::from_utf8(&plaintext).map_err(storage_unavailable)?;
        let response = CredentialResponse::parse_json(plaintext).map_err(storage_unavailable)?;
        if response.transaction_id.is_some() {
            return Err(storage_unavailable(()));
        }
        Ok(response)
    }
}

impl RowBinding {
    fn aad(&self, expiry_unix_ms: i64) -> Zeroizing<Vec<u8>> {
        let mut aad = Zeroizing::new(Vec::new());
        aad.extend_from_slice(PAYLOAD_DOMAIN);
        aad.extend_from_slice(&self.transaction);
        aad.extend_from_slice(&self.owner);
        aad.extend_from_slice(&expiry_unix_ms.to_be_bytes());
        aad
    }
}
