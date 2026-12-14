// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wallet-side request builders.

use core::fmt::{Debug, Formatter};

#[cfg(feature = "identity-jose")]
use openid4vci_types::CredentialResponse;
use openid4vci_types::{
    CredentialRequest, CredentialRequestEncryptionMetadata, CredentialResponseEncryption,
    CredentialResponseEncryptionMetadata, IssuerMetadata, Proofs,
};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{WalletError, WalletResult, WalletStatus};
use crate::resolve::{credential_request_batch_limit, ValidatedIssuance};
use crate::validate::validate_public_string;
#[cfg(feature = "identity-jose")]
use crate::{
    EncryptedCredentialRequest, JoseJweCredentialRequestEncryptor,
    JoseJweCredentialResponseDecryptor,
};

pub use crate::build_token_request::{AuthorizationCodeTokenRequest, PreAuthorizedTokenRequest};

/// Wallet-built Credential Request bundle with optional DPoP proof.
#[derive(PartialEq)]
pub struct WalletCredentialRequest {
    credential_request: CredentialRequest,
    credential_issuer: String,
    credential_endpoint: String,
    dpop_proof_jwt: Option<String>,
    request_encryption_required: bool,
    request_encryption_metadata: Option<CredentialRequestEncryptionMetadata>,
}

impl Debug for WalletCredentialRequest {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("WalletCredentialRequest")
            .field("credential_request", &self.credential_request)
            .field(
                "dpop_proof_jwt",
                &self.dpop_proof_jwt.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "request_encryption_required",
                &self.request_encryption_required,
            )
            .finish()
    }
}

impl Drop for WalletCredentialRequest {
    fn drop(&mut self) {
        self.dpop_proof_jwt.zeroize();
    }
}

impl WalletCredentialRequest {
    /// Creates a credential request for a credential configuration identifier.
    pub fn for_configuration_id(
        issuance: &ValidatedIssuance,
        credential_configuration_id: String,
        proofs: Option<Proofs>,
        credential_response_encryption: Option<CredentialResponseEncryption>,
        dpop_proof_jwt: Option<String>,
    ) -> WalletResult<Self> {
        validate_public_string(&credential_configuration_id)?;
        Self::new(
            issuance,
            CredentialRequest {
                credential_configuration_id: Some(credential_configuration_id),
                credential_identifier: None,
                proofs,
                credential_response_encryption,
                reallyme_zk_v1_issuance: None,
            },
            dpop_proof_jwt,
        )
    }

    /// Creates a credential request for a credential identifier from token response authorization details.
    ///
    /// The caller must obtain the identifier from the token response for this issuance.
    pub fn for_credential_identifier(
        issuance: &ValidatedIssuance,
        credential_identifier: String,
        proofs: Option<Proofs>,
        credential_response_encryption: Option<CredentialResponseEncryption>,
        dpop_proof_jwt: Option<String>,
    ) -> WalletResult<Self> {
        validate_public_string(&credential_identifier)?;
        Self::new(
            issuance,
            CredentialRequest {
                credential_configuration_id: None,
                credential_identifier: Some(credential_identifier),
                proofs,
                credential_response_encryption,
                reallyme_zk_v1_issuance: None,
            },
            dpop_proof_jwt,
        )
    }

    /// Creates a validated wallet credential request.
    pub fn new(
        issuance: &ValidatedIssuance,
        credential_request: CredentialRequest,
        dpop_proof_jwt: Option<String>,
    ) -> WalletResult<Self> {
        credential_request
            .validate()
            .map_err(|_| WalletError::new(WalletStatus::InvalidRequest))?;
        validate_batch_size(
            credential_request.proofs.as_ref(),
            issuance.max_batch_size(),
        )?;
        if let Some(jwt) = &dpop_proof_jwt {
            validate_public_string(jwt)?;
        }
        let (credential_issuer, credential_endpoint) =
            issuance.credential_route(credential_request.credential_configuration_id.as_deref())?;
        if let Some(encryption) = &credential_request.credential_response_encryption {
            validate_response_encryption_selection(
                encryption,
                issuance.response_encryption_metadata(),
            )?;
        }
        if issuance
            .response_encryption_metadata()
            .is_some_and(|metadata| metadata.encryption_required)
            && credential_request.credential_response_encryption.is_none()
        {
            return Err(WalletError::new(WalletStatus::ResponseEncryptionRequired));
        }
        let request_encryption_metadata = issuance.request_encryption_metadata().cloned();
        Ok(Self {
            request_encryption_required: credential_request
                .credential_response_encryption
                .is_some()
                || request_encryption_metadata
                    .as_ref()
                    .is_some_and(|metadata| metadata.encryption_required),
            credential_request,
            credential_issuer: credential_issuer.to_owned(),
            credential_endpoint: credential_endpoint.to_owned(),
            dpop_proof_jwt,
            request_encryption_metadata,
        })
    }

    /// Creates a request and checks that the supplied metadata still authorizes it.
    ///
    /// The metadata must retain the bound issuer, endpoint, authorization server,
    /// and encryption policy. A configuration selector must still be advertised.
    pub fn new_with_issuer_metadata(
        issuance: &ValidatedIssuance,
        credential_request: CredentialRequest,
        dpop_proof_jwt: Option<String>,
        issuer_metadata: &IssuerMetadata,
    ) -> WalletResult<Self> {
        issuer_metadata
            .validate()
            .map_err(|_| WalletError::new(WalletStatus::InvalidIssuerMetadata))?;
        issuance.validate_request_metadata(
            issuer_metadata,
            credential_request.credential_configuration_id.as_deref(),
        )?;
        // Refreshed metadata can tighten the limit. The original binding
        // also applies until the wallet explicitly starts a new interaction.
        validate_batch_size(
            credential_request.proofs.as_ref(),
            credential_request_batch_limit(issuer_metadata),
        )?;
        Self::new(issuance, credential_request, dpop_proof_jwt)
    }

    /// Returns the trusted Credential Issuer identifier for this request.
    #[must_use]
    pub fn credential_issuer(&self) -> &str {
        &self.credential_issuer
    }

    /// Returns the Credential Endpoint from the metadata bound to this request.
    #[must_use]
    pub fn credential_endpoint(&self) -> &str {
        &self.credential_endpoint
    }

    /// Returns the selected credential configuration identifier, if present.
    #[must_use]
    pub fn credential_configuration_id(&self) -> Option<&str> {
        self.credential_request
            .credential_configuration_id
            .as_deref()
    }

    /// Returns the supplied credential identifier, if present.
    #[must_use]
    pub fn credential_identifier(&self) -> Option<&str> {
        self.credential_request.credential_identifier.as_deref()
    }

    /// Returns the optional DPoP proof for the HTTP header boundary.
    #[must_use]
    pub fn dpop_proof_jwt(&self) -> Option<&str> {
        self.dpop_proof_jwt.as_deref()
    }

    /// Reports whether the request body must be transported as compact JWE.
    ///
    /// Encryption is mandatory when issuer metadata requires encrypted
    /// Credential Requests or when the Wallet requests an encrypted response.
    #[must_use]
    pub const fn requires_request_encryption(&self) -> bool {
        self.request_encryption_required
    }

    /// Serializes a request only when plaintext transport is permitted.
    ///
    /// This is the supported plaintext wire boundary. The inner request is not
    /// exposed so callers cannot accidentally serialize it after the Wallet or
    /// issuer committed to request encryption.
    pub fn plaintext_json(&self) -> WalletResult<Zeroizing<String>> {
        if self.request_encryption_required {
            return Err(WalletError::new(WalletStatus::RequestEncryptionRequired));
        }
        self.credential_request
            .to_json()
            .map(Zeroizing::new)
            .map_err(|_| WalletError::new(WalletStatus::InvalidRequest))
    }

    /// Encrypts the request using the issuer-advertised request-encryption key.
    #[cfg(feature = "identity-jose")]
    pub fn encrypt_request(
        &self,
        encryptor: &JoseJweCredentialRequestEncryptor,
    ) -> WalletResult<EncryptedCredentialRequest> {
        let metadata = self
            .request_encryption_metadata
            .as_ref()
            .ok_or_else(|| WalletError::new(WalletStatus::InvalidEncryptionParameters))?;
        encryptor.encrypt_request(&self.credential_request, metadata)
    }

    /// Returns response-encryption parameters requested by the Wallet.
    #[must_use]
    pub fn response_encryption(&self) -> Option<&CredentialResponseEncryption> {
        self.credential_request
            .credential_response_encryption
            .as_ref()
    }

    /// Parses a Credential Response while enforcing the request's encryption
    /// commitment. Supplying JSON after response encryption was requested is a
    /// downgrade and is rejected before parsing.
    #[cfg(feature = "identity-jose")]
    pub fn parse_response(
        &self,
        body: &str,
        decryptor: Option<&JoseJweCredentialResponseDecryptor>,
    ) -> WalletResult<CredentialResponse> {
        match (
            &self.credential_request.credential_response_encryption,
            decryptor,
        ) {
            (Some(_), Some(decryptor)) => decryptor.decrypt_response(body),
            (Some(_), None) => Err(WalletError::new(WalletStatus::ResponseEncryptionRequired)),
            (None, None) => CredentialResponse::parse_json(body)
                .map_err(|_| WalletError::new(WalletStatus::InvalidRequest)),
            (None, Some(_)) => Err(WalletError::new(WalletStatus::InvalidEncryptionParameters)),
        }
    }
}

fn validate_batch_size(proofs: Option<&Proofs>, limit: u64) -> WalletResult<()> {
    let proof_count = proofs.map_or(0, |proofs| {
        proofs
            .jwt
            .len()
            .max(proofs.di_vp.len())
            .max(proofs.attestation.len())
    });
    let proof_count =
        u64::try_from(proof_count).map_err(|_| WalletError::new(WalletStatus::InvalidRequest))?;
    if proof_count > limit {
        return Err(WalletError::new(WalletStatus::InvalidRequest));
    }
    Ok(())
}

fn validate_response_encryption_selection(
    encryption: &CredentialResponseEncryption,
    metadata: Option<&CredentialResponseEncryptionMetadata>,
) -> WalletResult<()> {
    let metadata =
        metadata.ok_or_else(|| WalletError::new(WalletStatus::InvalidEncryptionParameters))?;
    metadata
        .validate()
        .map_err(|_| WalletError::new(WalletStatus::InvalidIssuerMetadata))?;
    let algorithm = encryption
        .jwk
        .algorithm()
        .ok_or_else(|| WalletError::new(WalletStatus::InvalidEncryptionParameters))?;

    // Parameters in `credential_response_encryption` are a selection from the
    // issuer's advertised capabilities. Rejecting locally avoids a downgrade
    // or a request that the issuer can only reject after network transport.
    if !metadata
        .alg_values_supported
        .as_ref()
        .is_some_and(|values| values.iter().any(|value| value == algorithm))
        || !metadata
            .enc_values_supported
            .as_ref()
            .is_some_and(|values| values.iter().any(|value| value == &encryption.enc))
        || encryption.zip.as_ref().is_some_and(|zip| {
            !metadata
                .zip_values_supported
                .as_ref()
                .is_some_and(|values| values.iter().any(|value| value == zip))
        })
    {
        return Err(WalletError::new(WalletStatus::InvalidEncryptionParameters));
    }
    Ok(())
}
