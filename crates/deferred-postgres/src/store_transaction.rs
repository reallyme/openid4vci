// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Atomic PostgreSQL admission and claims for deferred responses.

use openid4vci_issuer::{
    IssuanceAuthorization, IssuerError, IssuerResult, IssuerStatus, OsTransactionIdGenerator,
    TransactionIdGenerator,
};
use openid4vci_types::{CredentialResponse, MAX_CREDENTIAL_RESPONSE_JSON_BYTES};
use reallyme_crypto::chacha20_poly1305::CHACHA20_POLY1305_TAG_LENGTH;
use reallyme_postgres_kit::{
    begin_transaction, commit_transaction, PostgresIsolationLevel, PostgresPool,
    PostgresTransactionPolicy,
};
use secrecy::SecretBox;
use zeroize::Zeroizing;

use crate::protect_response::ResponseProtection;

const MIN_TTL_MS: i64 = 1_000;
const MAX_TTL_MS: i64 = 86_400_000;
const CLAIM_POLICY: PostgresTransactionPolicy =
    PostgresTransactionPolicy::new(PostgresIsolationLevel::ReadCommitted, false);

const DATABASE_NOW: &str = "SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint";
const INSERT_READY: &str = "
    INSERT INTO openid4vci.deferred_ready_v1 (transaction_hash, owner_hash, expires_at_ms, nonce, ciphertext)
    SELECT $1, $2, $3, $4, $5
    WHERE $3 > floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint
    ON CONFLICT DO NOTHING";
// The first statement locks the candidate by identifier and owner without
// returning its payload. A second statement obtains database time **after**
// the lock wait. A request queued at expiry cannot claim using an earlier time.
const LOCK_OWNED: &str = "
    SELECT 1 FROM openid4vci.deferred_ready_v1
    WHERE transaction_hash = $1 AND owner_hash = $2 FOR UPDATE";
const TAKE_LIVE: &str = "
    DELETE FROM openid4vci.deferred_ready_v1
    WHERE transaction_hash = $1 AND owner_hash = $2
      AND expires_at_ms > floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint
    RETURNING expires_at_ms, nonce, ciphertext";
const PRUNE_EXPIRED: &str = "
    WITH batch AS (
      SELECT transaction_hash FROM openid4vci.deferred_ready_v1
      WHERE expires_at_ms <= floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint
      ORDER BY expires_at_ms LIMIT $1 FOR UPDATE SKIP LOCKED
    )
    DELETE FROM openid4vci.deferred_ready_v1 AS ready
    USING batch WHERE ready.transaction_hash = batch.transaction_hash";
const MAX_PRUNE_BATCH: u32 = 10_000;
const DURABLE_COMMIT: &str = "SET LOCAL synchronous_commit = 'on'";

/// Shared, grant-bound PostgreSQL store for ready credential responses.
///
/// Apply the adapter's SQL migration before creating the store. Each issuer
/// namespace must share the same secret across replicas. Use an independently
/// generated secret and a dedicated database namespace for each deployment.
pub struct PostgresDeferredStore {
    pool: PostgresPool,
    protection: ResponseProtection,
}

impl PostgresDeferredStore {
    /// Checks that the configured database serves the expected durable table.
    pub async fn connect(pool: PostgresPool, key: &SecretBox<[u8; 32]>) -> IssuerResult<Self> {
        let protection = ResponseProtection::new(key)?;
        let key_check = protection.key_check()?;
        let mut connection = pool.get().await.map_err(storage_unavailable)?;
        let transaction = begin_transaction(&mut connection, CLAIM_POLICY)
            .await
            .map_err(storage_unavailable)?;
        transaction
            .batch_execute(DURABLE_COMMIT)
            .await
            .map_err(storage_unavailable)?;
        let schema = transaction
            .query_one(
                "SELECT current_setting('fsync') = 'on' AND count(*) = 2 FROM pg_catalog.pg_class
                 WHERE relpersistence = 'p' AND relkind = 'r' AND oid IN
                   ('openid4vci.deferred_ready_v1'::regclass, 'openid4vci.deferred_keys_v1'::regclass)",
                &[],
            )
            .await
            .map_err(storage_unavailable)?;
        let durable: bool = schema.try_get(0).map_err(storage_unavailable)?;
        if !durable {
            return Err(storage_unavailable(()));
        }
        // Concurrent startups converge on one key. Compare in a new
        // READ COMMITTED statement after any conflicting insert finishes.
        transaction
            .execute(
                "INSERT INTO openid4vci.deferred_keys_v1 (singleton, key_check)
             VALUES (true, $1) ON CONFLICT DO NOTHING",
                &[&&key_check[..]],
            )
            .await
            .map_err(storage_unavailable)?;
        let valid: bool = transaction
            .query_one(
                "SELECT key_check = $1 FROM openid4vci.deferred_keys_v1 WHERE singleton",
                &[&&key_check[..]],
            )
            .await
            .map_err(storage_unavailable)?
            .try_get(0)
            .map_err(storage_unavailable)?;
        if !valid {
            return Err(storage_unavailable(()));
        }
        commit_transaction(transaction)
            .await
            .map_err(storage_unavailable)?;
        drop(connection);
        Ok(Self { pool, protection })
    }

    /// Persists a pre-encoded ready response, then returns the transaction handle.
    ///
    /// The backend clock sets the absolute deadline. The TTL must be between
    /// one second and 24 hours. The caller must encode and authorize the ready
    /// response at issuance before passing it here.
    pub async fn defer_ready(
        &self,
        owner: &IssuanceAuthorization,
        response: &CredentialResponse,
        ttl: core::time::Duration,
        poll_interval_seconds: u64,
    ) -> IssuerResult<CredentialResponse> {
        let ttl_ms = validate_lifetime(ttl, poll_interval_seconds)?;
        let transaction_id = Zeroizing::new(OsTransactionIdGenerator.generate_transaction_id()?);
        let deferred =
            CredentialResponse::deferred(transaction_id.to_string(), poll_interval_seconds)
                .map_err(|_| invalid_transaction())?;
        let binding = self.protection.bind(&transaction_id, owner)?;
        let mut connection = self.pool.get().await.map_err(storage_unavailable)?;
        let transaction = begin_transaction(&mut connection, CLAIM_POLICY)
            .await
            .map_err(storage_unavailable)?;
        transaction
            .batch_execute(DURABLE_COMMIT)
            .await
            .map_err(storage_unavailable)?;
        let now: i64 = transaction
            .query_one(DATABASE_NOW, &[])
            .await
            .map_err(storage_unavailable)?
            .try_get(0)
            .map_err(storage_unavailable)?;
        let expires = now.checked_add(ttl_ms).ok_or_else(invalid_transaction)?;
        let sealed = self.protection.seal(response, &binding, expires)?;
        let inserted = transaction
            .execute(
                INSERT_READY,
                &[
                    &&binding.transaction[..],
                    &&binding.owner[..],
                    &expires,
                    &&sealed.nonce.as_bytes()[..],
                    &sealed.ciphertext.as_bytes(),
                ],
            )
            .await
            .map_err(storage_unavailable)?;
        if inserted != 1 {
            return Err(storage_unavailable(()));
        }
        commit_transaction(transaction)
            .await
            .map_err(storage_unavailable)?;
        Ok(deferred)
    }

    /// Atomically claims an unexpired transaction for the authenticated grant.
    ///
    /// Absent, expired, consumed and foreign transactions share one error.
    /// Success is returned only after the database commits the deletion.
    pub async fn claim(
        &self,
        authorization: &IssuanceAuthorization,
        transaction_id: &str,
    ) -> IssuerResult<CredentialResponse> {
        let binding = self.protection.bind(transaction_id, authorization)?;
        let mut connection = self.pool.get().await.map_err(storage_unavailable)?;
        let transaction = begin_transaction(&mut connection, CLAIM_POLICY)
            .await
            .map_err(storage_unavailable)?;
        transaction
            .batch_execute(DURABLE_COMMIT)
            .await
            .map_err(storage_unavailable)?;
        if transaction
            .query_opt(
                LOCK_OWNED,
                &[&&binding.transaction[..], &&binding.owner[..]],
            )
            .await
            .map_err(storage_unavailable)?
            .is_none()
        {
            return Err(invalid_transaction());
        }
        let row = transaction
            .query_opt(TAKE_LIVE, &[&&binding.transaction[..], &&binding.owner[..]])
            .await
            .map_err(storage_unavailable)?
            .ok_or_else(invalid_transaction)?;
        let expires = row.try_get(0).map_err(storage_unavailable)?;
        let nonce: &[u8] = row.try_get(1).map_err(storage_unavailable)?;
        let ciphertext: &[u8] = row.try_get(2).map_err(storage_unavailable)?;
        let max_size = MAX_CREDENTIAL_RESPONSE_JSON_BYTES
            .checked_add(CHACHA20_POLY1305_TAG_LENGTH)
            .ok_or_else(|| storage_unavailable(()))?;
        if ciphertext.len() > max_size {
            return Err(storage_unavailable(()));
        }
        // If a key is misconfigured or a record is corrupt, dropping the SQL
        // transaction rolls back the delete. Never return the response early.
        let response = self
            .protection
            .open(nonce, ciphertext.to_vec(), &binding, expires)?;
        commit_transaction(transaction)
            .await
            .map_err(storage_unavailable)?;
        Ok(response)
    }

    /// Removes at most `limit` expired records without waiting on active claims.
    pub async fn prune_expired(&self, limit: u32) -> IssuerResult<u64> {
        if limit == 0 || limit > MAX_PRUNE_BATCH {
            return Err(invalid_transaction());
        }
        self.pool
            .get()
            .await
            .map_err(storage_unavailable)?
            .execute(PRUNE_EXPIRED, &[&i64::from(limit)])
            .await
            .map_err(storage_unavailable)
    }
}

pub(crate) fn invalid_transaction() -> IssuerError {
    IssuerError::new(IssuerStatus::InvalidTransaction)
}

pub(crate) fn validate_lifetime(
    ttl: core::time::Duration,
    interval_seconds: u64,
) -> IssuerResult<i64> {
    let ttl_ms = i64::try_from(ttl.as_millis()).map_err(|_| invalid_transaction())?;
    let interval_ms = interval_seconds
        .checked_mul(1_000)
        .ok_or_else(invalid_transaction)?;
    let interval_ms = i64::try_from(interval_ms).map_err(|_| invalid_transaction())?;
    if !(MIN_TTL_MS..=MAX_TTL_MS).contains(&ttl_ms) || interval_ms == 0 || interval_ms >= ttl_ms {
        return Err(invalid_transaction());
    }
    Ok(ttl_ms)
}

pub(crate) fn storage_unavailable<T>(_error: T) -> IssuerError {
    IssuerError::new(IssuerStatus::StorageUnavailable)
}
