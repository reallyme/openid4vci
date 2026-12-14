// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Source-bound authorization-code exchange for wallet HTTP integrations.

use reallyme_openid4vci_wallet::{
    AuthorizationCodeTokenRequest, TokenResponseSnapshot, ValidatedIssuance, WalletError,
    WalletResult, WalletStatus,
};
use reallyme_openid_oauth::{AuthorizationServerMetadata, GrantType};
use zeroize::Zeroizing;

const TOKEN_SUCCESS_STATUS: u16 = 200;

/// Exchanges an issuer-bound authorization code at its authenticated Token Endpoint.
///
/// The transport sends the existing OAuth form, applying the authorization
/// server's client authentication and sender-constrained token policy. It
/// must authenticate the exact endpoint and limit the response body to
/// [`reallyme_openid4vci_wallet::MAX_TOKEN_RESPONSE_BYTES`] while reading it.
pub fn exchange_authorization_code(
    issuance: &ValidatedIssuance,
    server: &AuthorizationServerMetadata,
    request: &AuthorizationCodeTokenRequest,
    post_form: impl FnOnce(
        &str,
        &AuthorizationCodeTokenRequest,
    ) -> WalletResult<(u16, Zeroizing<Vec<u8>>)>,
) -> WalletResult<TokenResponseSnapshot> {
    request.validate_issuance(issuance)?;
    server.validate().map_err(|_| invalid_server())?;
    if server.issuer != request.authorization_server()
        || server
            .grant_types_supported
            .as_ref()
            .is_some_and(|grants| !grants.contains(&GrantType::AuthorizationCode))
    {
        return Err(invalid_server());
    }
    let endpoint = server
        .token_endpoint
        .as_deref()
        .ok_or_else(invalid_server)?;
    let (status, body) = post_form(endpoint, request)?;
    if status != TOKEN_SUCCESS_STATUS {
        return Err(WalletError::new(WalletStatus::InvalidRequest));
    }
    TokenResponseSnapshot::from_response(issuance, &body)
}

const fn invalid_server() -> WalletError {
    WalletError::new(WalletStatus::InvalidAuthorizationServer)
}
