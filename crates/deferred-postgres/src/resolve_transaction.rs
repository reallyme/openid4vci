// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Deferred resolver for asynchronous issuer hosts.

use std::sync::Arc;

use openid4vci_issuer::{
    DeferredIssuer, DeferredResolution, IssuanceAuthorization, IssuanceOutcome, IssuerFuture,
    IssuerResult,
};

use crate::store_transaction::{storage_unavailable, PostgresDeferredStore};

/// Resolves ready deferred transactions through a shared PostgreSQL store.
pub struct PostgresDeferredIssuer {
    store: Arc<PostgresDeferredStore>,
}

impl PostgresDeferredIssuer {
    /// Uses the same store as the issuance provider that persists ready responses.
    pub fn new(store: Arc<PostgresDeferredStore>) -> Self {
        Self { store }
    }
}

impl DeferredIssuer for PostgresDeferredIssuer {
    fn resolve_deferred(
        &self,
        _authorization: &IssuanceAuthorization,
        _transaction_id: &str,
    ) -> IssuerResult<DeferredResolution> {
        // The synchronous endpoint has no executor for I/O. The Axum endpoint
        // and other asynchronous hosts use the provider's async entry point.
        Err(storage_unavailable(()))
    }

    fn resolve_deferred_async<'a>(
        &'a self,
        authorization: &'a IssuanceAuthorization,
        transaction_id: &'a str,
    ) -> IssuerFuture<'a, DeferredResolution> {
        Box::pin(async move {
            let response = self.store.claim(authorization, transaction_id).await?;
            Ok(DeferredResolution::new(IssuanceOutcome::Immediate(
                response,
            )))
        })
    }
}
