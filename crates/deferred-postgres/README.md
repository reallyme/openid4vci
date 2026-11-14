# Durable deferred issuance

The native PostgreSQL adapter persists ready credential responses for issuers
with multiple application replicas. It is a private workspace crate. It uses
the ReallyMe PostgreSQL pool for TLS and timeouts and the existing Axum issuer
provider interfaces for issuance and polling.

## Configure an issuer

1. Apply [the migration](migrations/0001_deferred_ready.sql) once to a dedicated
   issuer database. Give the runtime role schema usage and table `SELECT`,
   `INSERT`, `UPDATE`, and `DELETE` permissions on `deferred_ready_v1` and only
   `SELECT` and `INSERT` on `deferred_keys_v1`. Keep schema ownership and DDL
   permission with the migration role.
2. Connect a `PostgresPool` with certificate-validated TLS and create a
   `PostgresDeferredStore` with a 32-byte secret from the deployment's secret
   manager. Replicas of one issuer must share this secret. Use a different
   secret for each issuer database. Startup checks the key against the
   database. To replace it, stop all replicas, drain or invalidate outstanding
   transactions, and clear the key check with the migration role.
3. Configure the token validator to attach the authorization server's stable,
   high-entropy per-grant ID with `IssuanceAuthorization::with_grant_id` during
   issuance and polling. Preserve the ID across token refresh, and resolve the
   approved credential configuration from the authenticated grant. If the grant
   covers several configurations, resolve the configuration for the specific
   transaction through the host's authorization mapping. Use
   `PostgresDeferredIssuer` as the deferred provider. It validates transaction
   ownership within the same database transaction that claims the response.
4. Install `PostgresReadyCredentialIssuer` around an immediate credential
   provider, or call `PostgresDeferredStore::defer_ready` from an asynchronous
   issuer that already has a validated, final response to persist. Advertise the
   Deferred Credential Endpoint in issuer metadata. Schedule bounded
   `prune_expired` calls to reclaim expired rows and monitor table growth.

The provider adapters require the asynchronous issuer dispatch methods used by
the Axum router. Direct callers can await `defer_ready` and `claim` on the store.

The store applies the configured lifetime when it admits a ready response.
Choose a lifetime greater than the polling interval and at most 24 hours.
The database's clock determines expiry after the claim acquires the row lock.
The claim releases credentials only after the deletion commits with
`synchronous_commit` enabled. If delivery fails after commit, the transaction
remains consumed. Responses are encrypted at rest with XChaCha20-Poly1305 and
authenticated against the transaction, owner, and deadline.

Use a single writable primary, enabled `fsync`, reliable durable storage, and
a database clock that does not roll back. If the database can fail over,
configure synchronous replication and promote only a standby that contains
every acknowledged claim. Restoring an older backup can restore consumed rows.
Keep such a restore out of service until outstanding transaction handles have
been invalidated. Database selection and deployment are controlled by the issuer.

## Verify the adapter

Run `bash scripts/test-deferred-postgres.sh /path/to/postgresql/bin` from the
repository root with PostgreSQL 16 or later. The script initializes a disposable
cluster with a private Unix socket and runs the HTTP claim and crash-restart
integration test. The adapter accepts records that are ready at registration.
Pending jobs and eventual completion require their own durable workflow.
