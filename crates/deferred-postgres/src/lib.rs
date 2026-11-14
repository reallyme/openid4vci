// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! PostgreSQL persistence for grant-bound OpenID4VCI deferred issuance.

#![cfg(all(feature = "native", not(target_family = "wasm")))]

mod issue_deferred_response;
mod protect_response;
mod resolve_transaction;
mod store_transaction;

pub use issue_deferred_response::PostgresReadyCredentialIssuer;
pub use resolve_transaction::PostgresDeferredIssuer;
pub use store_transaction::PostgresDeferredStore;
