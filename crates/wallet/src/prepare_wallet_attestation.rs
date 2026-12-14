// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wallet client attestation preparation for one issuance authority.

use reallyme_openid_oauth::{
    AttestationClientAuthentication, AttestationPopRequest, AuthorizationServerMetadata,
    CompactJwt, JwtSigner,
};

use crate::{ValidatedIssuance, WalletError, WalletResult, WalletStatus};

impl ValidatedIssuance {
    /// Prepares the Client Attestation and proof headers for the bound AS.
    /// The Wallet Provider supplies the attestation. The caller supplies the
    /// attested key's signer, a fresh proof identifier, and the AS challenge
    /// when the selected profile requires one.
    pub fn prepare_wallet_attestation(
        &self,
        server: &AuthorizationServerMetadata,
        client_attestation: &CompactJwt,
        proof: &AttestationPopRequest,
        signer: &dyn JwtSigner,
    ) -> WalletResult<AttestationClientAuthentication> {
        server.validate().map_err(|_| invalid_server())?;
        if server.issuer != self.authorization_server() || proof.audience != server.issuer {
            return Err(invalid_server());
        }
        if server
            .client_attestation_pop_signing_alg_values_supported
            .as_ref()
            .is_some_and(|advertised| {
                !advertised
                    .iter()
                    .any(|allowed| allowed == signer.algorithm())
            })
        {
            return Err(invalid_attestation());
        }

        let proof = proof.sign(signer).map_err(|_| invalid_attestation())?;
        // Keep authentication in header parameters. The request body never
        // takes ownership of either bearer value.
        AttestationClientAuthentication::new(
            client_attestation.as_str().to_owned(),
            proof.as_str().to_owned(),
        )
        .map_err(|_| invalid_attestation())
    }
}

const fn invalid_server() -> WalletError {
    WalletError::new(WalletStatus::InvalidAuthorizationServer)
}

const fn invalid_attestation() -> WalletError {
    WalletError::new(WalletStatus::InvalidRequest)
}
