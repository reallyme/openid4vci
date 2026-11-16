// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Axum adapter for issuer and authorization-server routes.

mod configure;
mod dispatch_credential_request;
mod dispatch_protected_request;
mod handle;
mod respond;

#[cfg(kani)]
#[path = "../tests/credential_dispatch_proofs.rs"]
mod credential_dispatch_proofs;

#[cfg(kani)]
#[path = "../tests/protected_dispatch_proofs.rs"]
mod protected_dispatch_proofs;

pub use configure::{
    default_max_body_bytes, issuer_router, issuer_router_at_path, AxumIssuerError, AxumIssuerParts,
    AxumIssuerSecurityPolicy, AxumIssuerState,
};
