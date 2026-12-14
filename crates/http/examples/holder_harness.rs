// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serve the OIDF OpenID4VCI Wallet conformance harness over HTTP.
//!
//! This executable exposes the conformance control-plane endpoint that OIDF
//! wallet-role plans can call with Credential Offer launches. Public HTTPS is
//! provided outside this process by CI ingress or a tunnel when the suite is
//! remote.

use std::env;
use std::net::SocketAddr;

use openid4vci_http::wallet_harness::{wallet_harness_router, WalletHarnessState};
use secrecy::SecretString;
use thiserror::Error;

const DEFAULT_BIND_ADDRESS: &str = "127.0.0.1:8788";
const CONTROL_TOKEN_ENV: &str = "OIDF_HARNESS_CONTROL_TOKEN";

#[derive(Debug, Error)]
enum WalletHarnessServeError {
    #[error("invalid_bind_address")]
    InvalidBindAddress,
    #[error("unexpected_argument")]
    UnexpectedArgument,
    #[error("bind_failed")]
    BindFailed,
    #[error("serve_failed")]
    ServeFailed,
    #[error("public_bind_forbidden")]
    PublicBindForbidden,
    #[error("invalid_control_token")]
    InvalidControlToken,
}

#[tokio::main]
async fn main() -> Result<(), WalletHarnessServeError> {
    let bind = bind_address()?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|_| WalletHarnessServeError::BindFailed)?;
    let mut state = WalletHarnessState::new();
    if let Ok(token) = env::var(CONTROL_TOKEN_ENV) {
        state = state
            .with_control_token(SecretString::from(token))
            .map_err(|_| WalletHarnessServeError::InvalidControlToken)?;
    }
    let app = wallet_harness_router(state);

    axum::serve(listener, app)
        .await
        .map_err(|_| WalletHarnessServeError::ServeFailed)
}

fn bind_address() -> Result<SocketAddr, WalletHarnessServeError> {
    let mut args = env::args();
    let _binary = args.next();
    let raw = match args.next() {
        Some(value) => value,
        None => DEFAULT_BIND_ADDRESS.to_owned(),
    };
    if args.next().is_some() {
        return Err(WalletHarnessServeError::UnexpectedArgument);
    }

    let address: SocketAddr = raw
        .parse()
        .map_err(|_| WalletHarnessServeError::InvalidBindAddress)?;
    if !address.ip().is_loopback() {
        return Err(WalletHarnessServeError::PublicBindForbidden);
    }
    Ok(address)
}
