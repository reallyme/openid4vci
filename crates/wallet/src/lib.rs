// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wallet-side builders for OpenID4VCI requests.

mod build_authorization_details;
mod build_authorization_url;
mod build_key_proof;
mod build_token_request;
#[cfg(feature = "identity-jose")]
mod credential_jwe;
#[cfg(feature = "identity-jose")]
mod credential_jwe_key;
#[cfg(feature = "identity-jose")]
mod validate_credential_jwk_bounds;
mod validate_received_claims;

pub mod error;
pub mod metadata;
mod prepare_wallet_attestation;
pub mod request;
pub mod resolve;
mod resolve_metadata;
mod retain_token_response;
pub mod secret;

mod validate;

pub use build_key_proof::{KeyProofJwtRequest, KeyProofSigner};
#[cfg(feature = "identity-jose")]
pub use credential_jwe::{
    CredentialJweContentEncryptionAlgorithm, EncryptedCredentialRequest,
    JoseJweCredentialRequestEncryptor, JoseJweCredentialResponseDecryptor,
};
#[cfg(feature = "identity-jose")]
pub use credential_jwe_key::CredentialJwePrivateKey;
pub use error::{WalletError, WalletResult, WalletStatus};
pub use metadata::{
    verify_signed_issuer_metadata, ParsedSignedIssuerMetadata, SignedIssuerMetadataJwt,
    SignedIssuerMetadataTrustVerifier, SignedIssuerMetadataValidationContext,
    SignedMetadataAlgorithm, SignedMetadataSignerTrustPurpose, SignedMetadataTrustEvidence,
    SignedMetadataTrustEvidenceInput, SignedMetadataTrustPurpose, VerifiedSignedIssuerMetadata,
};
pub use request::{
    AuthorizationCodeTokenRequest, PreAuthorizedTokenRequest, WalletCredentialRequest,
};
pub use resolve::{
    resolve_credential_offer_uri, validate_offer_authorization_servers, CredentialOfferFetcher,
    CredentialOfferGrantType, ValidatedCredentialOffer, ValidatedIssuance,
};
pub use resolve_metadata::{
    credential_issuer_metadata_url, resolve_credential_issuer_metadata,
    CredentialIssuerMetadataFetcher,
};
pub use secret::{AuthorizationCode, PreAuthorizedCode, TransactionCode};

pub use retain_token_response::{TokenResponseSnapshot, MAX_TOKEN_RESPONSE_BYTES};
