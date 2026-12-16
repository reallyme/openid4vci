// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Build OpenID4VCI key proof JWTs from wallet-owned signing material.

use core::fmt::{Debug, Formatter};

use openid4vci_types::{IssuerMetadata, NonceResponse};
use reallyme_openid_oauth::jwt::sign_compact_jwt;
use reallyme_openid_oauth::{jwk_thumbprint, CompactJwt, DpopHeader, JwtSigner};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde_json::Value;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::{WalletError, WalletResult, WalletStatus};

const KEY_PROOF_JWT_TYPE: &str = "openid4vci-proof+jwt";

/// Validated inputs for one OpenID4VCI key proof JWT.
pub struct KeyProofJwtRequest {
    signing_algorithm: String,
    public_jwk: Value,
    public_jwk_thumbprint: String,
    audience: String,
    issued_at: i64,
    nonce: Option<SecretString>,
    key_attestation: Option<SecretString>,
}

impl KeyProofJwtRequest {
    /// Validate proof inputs and bind the public JWK to the selected algorithm.
    pub fn new(
        signing_algorithm: String,
        public_jwk: Value,
        audience: String,
        issued_at: i64,
        nonce: SecretString,
        key_attestation: Option<SecretString>,
    ) -> WalletResult<Self> {
        Self::validated(
            signing_algorithm,
            public_jwk,
            audience,
            issued_at,
            Some(nonce),
            key_attestation,
        )
    }

    /// Build a base OpenID4VCI proof from authenticated issuer metadata and
    /// the response obtained from that issuer's Nonce Endpoint. Validate any
    /// stricter profile requirements before selecting this issuer.
    pub fn from_metadata(
        signing_algorithm: String,
        mut public_jwk: Value,
        metadata: &IssuerMetadata,
        issued_at: i64,
        response: Option<&NonceResponse>,
        key_attestation: Option<SecretString>,
    ) -> WalletResult<Self> {
        if metadata.validate().is_err()
            || metadata.nonce_endpoint.is_some() != response.is_some()
            || response.is_some_and(|value| value.validate().is_err())
        {
            zeroize_json_strings(&mut public_jwk);
            return Err(proof_error());
        }
        Self::validated(
            signing_algorithm,
            public_jwk,
            metadata.credential_issuer.clone(),
            issued_at,
            response.map(|value| SecretString::from(value.c_nonce.clone())),
            key_attestation,
        )
    }

    fn validated(
        signing_algorithm: String,
        mut public_jwk: Value,
        audience: String,
        issued_at: i64,
        nonce: Option<SecretString>,
        key_attestation: Option<SecretString>,
    ) -> WalletResult<Self> {
        let thumbprint = jwk_thumbprint(&public_jwk)
            .map(Zeroizing::new)
            .map_err(|_| proof_error());
        if validate_audience(&audience).is_err()
            || issued_at <= 0
            || nonce.as_ref().is_some_and(|value| {
                value.expose_secret().trim().is_empty()
                    || value.expose_secret().chars().any(char::is_control)
            })
            || DpopHeader::new(signing_algorithm.clone(), public_jwk.clone()).is_err()
            || !valid_optional_compact_jwt(&key_attestation)
        {
            zeroize_json_strings(&mut public_jwk);
            return Err(proof_error());
        }
        let mut public_jwk_thumbprint = match thumbprint {
            Ok(thumbprint) => thumbprint,
            Err(error) => {
                zeroize_json_strings(&mut public_jwk);
                return Err(error);
            }
        };
        Ok(Self {
            signing_algorithm,
            public_jwk,
            public_jwk_thumbprint: core::mem::take(&mut *public_jwk_thumbprint),
            audience,
            issued_at,
            nonce,
            key_attestation,
        })
    }

    /// Sign the validated request with the key bound at construction.
    pub fn sign(&self, signer: &dyn KeyProofSigner) -> WalletResult<CompactJwt> {
        self.validate_signer(signer)?;
        let header = KeyProofHeader {
            algorithm: self.signing_algorithm.as_str(),
            public_jwk: &self.public_jwk,
            proof_type: KEY_PROOF_JWT_TYPE,
            key_attestation: self
                .key_attestation
                .as_ref()
                .map(SecretString::expose_secret),
        };
        let claims = KeyProofClaims {
            audience: self.audience.as_str(),
            issued_at: self.issued_at,
            nonce: self.nonce.as_ref().map(SecretString::expose_secret),
        };
        sign_compact_jwt(&header, &claims, signer).map_err(|_| proof_error())
    }

    /// Sign a batch only after every key and signer binding has been checked.
    ///
    /// `maximum_batch_size` is the issuer's advertised batch limit, further
    /// bounded by the wallet's resource policy. RFC 7638 identity ignores JWK
    /// aliases: changing `kid` cannot make the same public key eligible for two
    /// proofs. Construction already rejects certificate-based key resolution.
    /// No signer is invoked for an invalid batch. Returned compact tokens retain their wiping owners if a
    /// later signer fails. The caller still selects the authenticated issuer,
    /// nonce, and permitted algorithms before constructing these requests.
    pub fn sign_batch(
        requests: &[(&Self, &dyn KeyProofSigner)],
        maximum_batch_size: usize,
    ) -> WalletResult<Vec<CompactJwt>> {
        let (first, _) = requests.first().ok_or_else(proof_error)?;
        if requests.len() > maximum_batch_size {
            return Err(proof_error());
        }
        let mut keys = std::collections::BTreeSet::new();
        for (request, signer) in requests {
            request.validate_signer(*signer)?;
            if request.audience != first.audience
                || request.nonce.as_ref().map(SecretString::expose_secret)
                    != first.nonce.as_ref().map(SecretString::expose_secret)
                || !keys.insert(request.public_jwk_thumbprint.as_str())
            {
                return Err(proof_error());
            }
        }
        requests
            .iter()
            .map(|(request, signer)| request.sign(*signer))
            .collect()
    }

    fn validate_signer(&self, signer: &dyn KeyProofSigner) -> WalletResult<()> {
        if signer.algorithm() != self.signing_algorithm
            || signer.public_jwk_thumbprint() != self.public_jwk_thumbprint
        {
            return Err(proof_error());
        }
        Ok(())
    }
}

impl Debug for KeyProofJwtRequest {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("KeyProofJwtRequest([REDACTED])")
    }
}

impl Drop for KeyProofJwtRequest {
    fn drop(&mut self) {
        self.signing_algorithm.zeroize();
        self.audience.zeroize();
        self.public_jwk_thumbprint.zeroize();
        zeroize_json_strings(&mut self.public_jwk);
    }
}

/// Signer contract that proves which public key backs a key-proof signature.
///
/// Implementations must derive the returned RFC 7638 thumbprint from the key
/// handle actually used by [`JwtSigner::sign`]. A caller-supplied label is not
/// sufficient for hardware-backed or remotely managed signers.
pub trait KeyProofSigner: JwtSigner {
    /// RFC 7638 thumbprint of the signing key's public JWK.
    fn public_jwk_thumbprint(&self) -> &str;
}

#[derive(Serialize)]
struct KeyProofHeader<'a> {
    #[serde(rename = "alg")]
    algorithm: &'a str,
    #[serde(rename = "jwk")]
    public_jwk: &'a Value,
    #[serde(rename = "typ")]
    proof_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_attestation: Option<&'a str>,
}

#[derive(Serialize)]
struct KeyProofClaims<'a> {
    #[serde(rename = "aud")]
    audience: &'a str,
    #[serde(rename = "iat")]
    issued_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<&'a str>,
}

fn validate_audience(value: &str) -> WalletResult<()> {
    let url = Url::parse(value).map_err(|_| proof_error())?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(proof_error());
    }
    Ok(())
}

fn valid_optional_compact_jwt(value: &Option<SecretString>) -> bool {
    value
        .as_ref()
        .is_none_or(|jwt| CompactJwt::new(jwt.expose_secret().to_owned()).is_ok())
}

fn zeroize_json_strings(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(values) => values.iter_mut().for_each(zeroize_json_strings),
        Value::Object(values) => values.values_mut().for_each(zeroize_json_strings),
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

const fn proof_error() -> WalletError {
    WalletError::new(WalletStatus::InvalidRequest)
}

#[cfg(test)]
#[path = "build_key_proof_tests.rs"]
mod tests;
