// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Connects an immediate issuance provider to durable ready-response storage.

use std::sync::Arc;
use std::time::Duration;

use openid4vci_issuer::{
    validate_response_credential_count_with_verified_proofs, CredentialIssuer,
    IssuanceAuthorization, IssuanceOutcome, IssuerFuture, IssuerResult, VerifiedProofSet,
};
use openid4vci_types::{CredentialRequest, CredentialSelector};

use crate::store_transaction::{invalid_transaction, storage_unavailable, PostgresDeferredStore};

/// Persists a wrapped issuer's ready credentials before sending a transaction handle.
pub struct PostgresReadyCredentialIssuer {
    issuer: Arc<dyn CredentialIssuer + Send + Sync>,
    store: Arc<PostgresDeferredStore>,
    ttl: Duration,
    interval_seconds: u64,
}

impl PostgresReadyCredentialIssuer {
    /// Wraps an issuer that produces immediate, fully encoded responses.
    ///
    /// The interval must be positive and shorter than the record lifetime.
    pub fn new(
        issuer: Arc<dyn CredentialIssuer + Send + Sync>,
        store: Arc<PostgresDeferredStore>,
        ttl: Duration,
        interval_seconds: u64,
    ) -> IssuerResult<Self> {
        crate::store_transaction::validate_lifetime(ttl, interval_seconds)?;
        Ok(Self {
            issuer,
            store,
            ttl,
            interval_seconds,
        })
    }
}

impl CredentialIssuer for PostgresReadyCredentialIssuer {
    fn issue(
        &self,
        _authorization: &IssuanceAuthorization,
        _request: &CredentialRequest,
        _selector: &CredentialSelector,
        _verified_proofs: Option<&VerifiedProofSet>,
    ) -> IssuerResult<IssuanceOutcome> {
        Err(storage_unavailable(()))
    }

    fn issue_async<'a>(
        &'a self,
        authorization: &'a IssuanceAuthorization,
        request: &'a CredentialRequest,
        selector: &'a CredentialSelector,
        verified_proofs: Option<&'a VerifiedProofSet>,
    ) -> IssuerFuture<'a, IssuanceOutcome> {
        Box::pin(async move {
            if authorization.grant_id().is_none() {
                return Err(invalid_transaction());
            }
            let outcome = self
                .issuer
                .issue_async(authorization, request, selector, verified_proofs)
                .await?;
            let IssuanceOutcome::Immediate(ready) = outcome else {
                return Err(invalid_transaction());
            };
            validate_response_credential_count_with_verified_proofs(
                request,
                verified_proofs,
                &ready,
            )?;
            self.store
                .defer_ready(authorization, &ready, self.ttl, self.interval_seconds)
                .await
                .map(IssuanceOutcome::Deferred)
        })
    }
}
