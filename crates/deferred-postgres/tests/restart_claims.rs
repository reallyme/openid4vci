// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration checks against a real, disposable PostgreSQL instance.

#![cfg(all(feature = "native", not(target_family = "wasm")))]

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::Router;
use openid4vci_deferred_postgres::{
    PostgresDeferredIssuer, PostgresDeferredStore, PostgresReadyCredentialIssuer,
};
use openid4vci_http::{
    default_max_body_bytes, issuer_router, AccessTokenValidator, AxumIssuerParts,
    AxumIssuerSecurityPolicy, AxumIssuerState, CredentialAuthorizationDecision,
    IssuerHttpSecurityConfig, OAuthHttpError, OAuthHttpErrorReason, OAuthHttpResult, SystemClock,
    ValidatedAccessToken,
};
use openid4vci_issuer::{
    AuthenticatedNonceManager, CredentialEndpointConfig, CredentialIssuer,
    CredentialResponseEncryptor, EncryptedCredentialResponse, IssuanceAuthorization,
    IssuanceGrantId, IssuanceOutcome, IssuerError, IssuerResult, IssuerStatus, NotificationHandler,
    ProofVerificationContext, ProofVerifier, VerifiedProofSet,
};
use openid4vci_types::{
    CredentialConfiguration, CredentialEnvelope, CredentialFormat, CredentialRequest,
    CredentialResponse, CredentialResponseEncryption, CredentialSelector,
    DeferredCredentialErrorCode, DeferredCredentialErrorResponse, DeferredCredentialRequest,
    IssuerMetadata, NotificationRequest, Proofs, MAX_CREDENTIAL_RESPONSE_JSON_BYTES,
};
use reallyme_crypto::sha2::digest;
use reallyme_postgres_kit::{PostgresConfig, PostgresPool};
use secrecy::SecretBox;
use tokio::sync::Barrier;
use tower::ServiceExt;

const ISSUER: &str = "https://issuer.example";
const CONFIG: &str = "pid";
const OTHER_CONFIG: &str = "pid-other";
const CLIENT: &str = "same-client";
const OWNER: &str = "Bearer owner";
const WRONG_GRANT: &str = "Bearer other-grant";
const WRONG_CONFIG: &str = "Bearer other-configuration";
const NO_GRANT: &str = "Bearer missing-grant";
const REFRESHED_OWNER: &str = "Bearer refreshed-owner";
const LIVE_TTL: Duration = Duration::from_secs(120);
const EXPIRING_TTL: Duration = Duration::from_secs(3);
const MIGRATION: &str = include_str!("../migrations/0001_deferred_ready.sql");

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the disposable database started by scripts/test-deferred-postgres.sh"]
async fn durable_claims_survive_replica_and_database_restart() -> IssuerResult<()> {
    let config = PostgresConfig::from_env_prefix("DEFERRED_TEST_DB").map_err(unavailable)?;
    let master = SecretBox::new(Box::new([0x52; 32]));
    let first_pool = PostgresPool::connect(&config).await.map_err(unavailable)?;
    let migration = first_pool.get().await.map_err(unavailable)?;
    migration
        .batch_execute(MIGRATION)
        .await
        .map_err(unavailable)?;
    drop(migration);
    let second_pool = PostgresPool::connect(&config).await.map_err(unavailable)?;
    let first = Arc::new(PostgresDeferredStore::connect(first_pool.clone(), &master).await?);
    let second = Arc::new(PostgresDeferredStore::connect(second_pool.clone(), &master).await?);
    let wrong_key = SecretBox::new(Box::new([0x16; 32]));
    assert_eq!(
        PostgresDeferredStore::connect(second_pool.clone(), &wrong_key)
            .await
            .err()
            .map(|error| error.status()),
        Some(IssuerStatus::StorageUnavailable)
    );
    let first_router = replica(first.clone())?;
    let second_router = replica(second.clone())?;
    let owner = grant("owner").map_err(unavailable)?;
    let ready = ready_response()?;
    assert_eq!(
        first
            .defer_ready(&owner, &ready, Duration::from_secs(1), 1)
            .await
            .err()
            .map(|error| error.status()),
        Some(IssuerStatus::InvalidTransaction)
    );

    let contested = issue(first_router.clone()).await?;
    let contested = transaction_id(&contested)?;
    for header in [WRONG_GRANT, WRONG_CONFIG, NO_GRANT] {
        assert_rejected(poll(first_router.clone(), header, contested).await?)?;
    }
    let gate = Barrier::new(2);
    let (left, right) = tokio::join!(
        async {
            gate.wait().await;
            poll(first_router.clone(), OWNER, contested).await
        },
        async {
            gate.wait().await;
            poll(second_router.clone(), REFRESHED_OWNER, contested).await
        },
    );
    let left = left?;
    let right = right?;
    let (winner, loser) = if left.0 == StatusCode::OK {
        (left, right)
    } else {
        (right, left)
    };
    assert_eq!(winner.0, StatusCode::OK);
    assert_eq!(
        CredentialResponse::parse_json(&winner.1).map_err(unavailable)?,
        ready
    );
    assert_rejected(loser)?;
    assert_expiry_is_checked_after_lock(&first_pool, &second, &owner, &ready).await?;
    assert_corruption_does_not_commit_claim(&first_pool, &second, &owner, &ready).await?;

    // Returning a resolution marks the commit boundary. Dropping the response
    // simulates a replica that stops before the client receives those bytes.
    let lost = first.defer_ready(&owner, &ready, LIVE_TTL, 1).await?;
    let lost = transaction_id(&lost)?;
    drop(second.claim(&owner, lost).await?);
    let live = first.defer_ready(&owner, &ready, LIVE_TTL, 1).await?;
    let expiring = first.defer_ready(&owner, &ready, EXPIRING_TTL, 1).await?;
    drop((
        first_router,
        second_router,
        first,
        second,
        first_pool,
        second_pool,
    ));

    let control = DatabaseControl::from_environment()?;
    control.run(&["-m", "immediate", "-w", "stop"])?;
    tokio::time::sleep(EXPIRING_TTL).await;
    control.run(&["-l", control.log.as_str(), "-w", "start"])?;
    let restarted_pool = PostgresPool::connect(&config).await.map_err(unavailable)?;
    let restarted = Arc::new(PostgresDeferredStore::connect(restarted_pool, &master).await?);
    let restarted_router = replica(restarted.clone())?;
    for transaction in [contested, lost, transaction_id(&expiring)?] {
        assert_rejected(poll(restarted_router.clone(), OWNER, transaction).await?)?;
    }
    assert_eq!(restarted.prune_expired(50).await?, 2);
    let live = transaction_id(&live)?;
    assert_eq!(
        poll(restarted_router.clone(), OWNER, live).await?.0,
        StatusCode::OK
    );
    assert_rejected(poll(restarted_router, OWNER, live).await?)?;
    Ok(())
}

fn assert_rejected((status, body): (StatusCode, String)) -> IssuerResult<()> {
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let result = DeferredCredentialErrorResponse::parse_json(&body).map_err(unavailable)?;
    assert_eq!(
        result.error,
        DeferredCredentialErrorCode::InvalidTransactionId
    );
    Ok(())
}

async fn assert_corruption_does_not_commit_claim(
    pool: &PostgresPool,
    replica: &PostgresDeferredStore,
    owner: &IssuanceAuthorization,
    ready: &CredentialResponse,
) -> IssuerResult<()> {
    let deferred = replica.defer_ready(owner, ready, LIVE_TTL, 1).await?;
    let id = transaction_id(&deferred)?;
    let hash = digest(id.as_bytes());
    let key: &[u8] = hash.as_bytes();
    let connection = pool.get().await.map_err(unavailable)?;
    let row = connection
        .query_one(
            "SELECT ciphertext FROM openid4vci.deferred_ready_v1 WHERE transaction_hash = $1",
            &[&key],
        )
        .await
        .map_err(unavailable)?;
    let original: Vec<u8> = row.try_get(0).map_err(unavailable)?;
    let mut corrupted = original.clone();
    let first = corrupted.first_mut().ok_or_else(|| unavailable(()))?;
    *first ^= 1;
    let replace =
        "UPDATE openid4vci.deferred_ready_v1 SET ciphertext = $2 WHERE transaction_hash = $1";
    assert_eq!(
        connection
            .execute(replace, &[&key, &corrupted])
            .await
            .map_err(unavailable)?,
        1
    );
    assert_eq!(
        replica
            .claim(owner, id)
            .await
            .err()
            .map(|error| error.status()),
        Some(IssuerStatus::StorageUnavailable)
    );
    assert_eq!(
        connection
            .execute(replace, &[&key, &original])
            .await
            .map_err(unavailable)?,
        1
    );
    assert_eq!(&replica.claim(owner, id).await?, ready);
    Ok(())
}

async fn assert_expiry_is_checked_after_lock(
    pool: &PostgresPool,
    replica: &Arc<PostgresDeferredStore>,
    owner: &IssuanceAuthorization,
    ready: &CredentialResponse,
) -> IssuerResult<()> {
    let deferred = replica.defer_ready(owner, ready, EXPIRING_TTL, 1).await?;
    let id = transaction_id(&deferred)?;
    let hash = digest(id.as_bytes());
    let mut connection = pool.get().await.map_err(unavailable)?;
    let lock = connection.transaction().await.map_err(unavailable)?;
    lock.query_one(
        "SELECT 1 FROM openid4vci.deferred_ready_v1 WHERE transaction_hash = $1 FOR UPDATE",
        &[&&hash.as_bytes()[..]],
    )
    .await
    .map_err(unavailable)?;
    let other_replica = replica.clone();
    let owned_id = zeroize::Zeroizing::new(id.to_owned());
    let claim = tokio::spawn(async move {
        let owner = grant("owner").map_err(unavailable)?;
        other_replica.claim(&owner, &owned_id).await
    });
    // Ensure the contender really began claiming before expiry, even if
    // the test runtime schedules the two clients at different speeds.
    let observer = pool.get().await.map_err(unavailable)?;
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let waiting: bool = observer
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock'
                 AND query LIKE '%owner_hash = $2 FOR UPDATE%')",
                    &[],
                )
                .await
                .map_err(unavailable)?
                .try_get(0)
                .map_err(unavailable)?;
            if waiting {
                return Ok::<(), IssuerError>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .map_err(unavailable)??;
    tokio::time::sleep(EXPIRING_TTL).await;
    lock.commit().await.map_err(unavailable)?;
    assert_eq!(
        claim
            .await
            .map_err(unavailable)?
            .err()
            .map(|error| error.status()),
        Some(IssuerStatus::InvalidTransaction)
    );
    Ok(())
}

fn transaction_id(response: &CredentialResponse) -> IssuerResult<&str> {
    response
        .transaction_id
        .as_deref()
        .ok_or_else(|| unavailable(()))
}

async fn issue(router: Router) -> IssuerResult<CredentialResponse> {
    let input = Request::post("/credential")
        .header("authorization", OWNER)
        .header("content-type", "application/json")
        .body(Body::from(r#"{"credential_configuration_id":"pid"}"#))
        .map_err(unavailable)?;
    let (status, body) = exchange(router, input).await?;
    assert_eq!(status, StatusCode::ACCEPTED);
    CredentialResponse::parse_json(&body).map_err(unavailable)
}

async fn poll(
    router: Router,
    authorization: &str,
    transaction_id: &str,
) -> IssuerResult<(StatusCode, String)> {
    let poll = DeferredCredentialRequest {
        transaction_id: transaction_id.to_owned(),
        credential_response_encryption: None,
    };
    let request = Request::post("/deferred_credential")
        .header("authorization", authorization)
        .header("content-type", "application/json")
        .body(Body::from(poll.to_json().map_err(unavailable)?))
        .map_err(unavailable)?;
    exchange(router, request).await
}

async fn exchange(router: Router, request: Request<Body>) -> IssuerResult<(StatusCode, String)> {
    let response = router.oneshot(request).await.map_err(unavailable)?;
    let status = response.status();
    let body = to_bytes(response.into_body(), MAX_CREDENTIAL_RESPONSE_JSON_BYTES)
        .await
        .map_err(unavailable)?;
    Ok((
        status,
        String::from_utf8(body.to_vec()).map_err(unavailable)?,
    ))
}

fn replica(store: Arc<PostgresDeferredStore>) -> IssuerResult<Router> {
    let metadata = IssuerMetadata::builder(ISSUER.to_owned(), [ISSUER, "/credential"].concat())
        .deferred_credential_endpoint([ISSUER, "/deferred_credential"].concat())
        .credential_configuration(CONFIG.to_owned(), configuration())
        .credential_configuration(OTHER_CONFIG.to_owned(), configuration())
        .build()
        .map_err(unavailable)?;
    let mut configs = BTreeMap::new();
    for id in [CONFIG, OTHER_CONFIG] {
        configs.insert(
            id.to_owned(),
            CredentialEndpointConfig::from_metadata(&metadata, id, None)?,
        );
    }
    let state = AxumIssuerState::new(AxumIssuerParts {
        metadata,
        credential_configs: configs,
        security_policy: AxumIssuerSecurityPolicy::interoperability(),
        authorization_server_metadata: None,
        oauth_authorization_server: None,
        access_token_validator: Arc::new(GrantValidator),
        metadata_signer: None,
        nonce_manager: Arc::new(AuthenticatedNonceManager::with_generated_key()?),
        nonce_ttl_seconds: 60,
        proof_verifier: Arc::new(UnusedProviders),
        credential_issuer: Arc::new(PostgresReadyCredentialIssuer::new(
            Arc::new(ImmediateProvider),
            store.clone(),
            LIVE_TTL,
            1,
        )?),
        response_encryptor: Arc::new(UnusedProviders),
        request_decryptor: None,
        http_security: IssuerHttpSecurityConfig {
            dpop: None,
            wallet_attestation: None,
        },
        dpop_verifier: None,
        attestation_client_authentication_verifier: None,
        wallet_attestation_evidence_recorder: None,
        deferred_issuer: Arc::new(PostgresDeferredIssuer::new(store)),
        notification_handler: Arc::new(UnusedProviders),
        max_body_bytes: default_max_body_bytes(),
        clock: Arc::new(SystemClock),
    })
    .map_err(unavailable)?;
    Ok(issuer_router(state))
}

fn configuration() -> CredentialConfiguration {
    CredentialConfiguration::new(CredentialFormat::SdJwtVc)
}

fn grant(token: &str) -> OAuthHttpResult<IssuanceAuthorization> {
    let (configuration, id) = match token {
        "owner" | "refreshed-owner" => (CONFIG, Some(0x11)),
        "other-grant" => (CONFIG, Some(0x12)),
        "other-configuration" => (OTHER_CONFIG, Some(0x11)),
        "missing-grant" => (CONFIG, None),
        _ => return Err(OAuthHttpError::new(OAuthHttpErrorReason::InvalidClient)),
    };
    let authorization =
        IssuanceAuthorization::new(configuration.to_owned(), "same-subject".to_owned(), [0; 32])
            .and_then(|context| context.with_client_id(CLIENT.to_owned()))
            .map_err(|_| OAuthHttpError::new(OAuthHttpErrorReason::InvalidClient))?;
    Ok(match id {
        Some(id) => authorization.with_grant_id(IssuanceGrantId::new([id; 32])),
        None => authorization,
    })
}

struct GrantValidator;

impl AccessTokenValidator for GrantValidator {
    fn validate_access_token(&self, token: &str) -> OAuthHttpResult<ValidatedAccessToken> {
        grant(token)?;
        ValidatedAccessToken::new(CLIENT.to_owned(), None)
    }

    fn authorize_credential_request(
        &self,
        token: &str,
        selector: &CredentialSelector,
    ) -> OAuthHttpResult<CredentialAuthorizationDecision> {
        let authorization = grant(token)?;
        if matches!(selector, CredentialSelector::ConfigurationId(id)
            if id == authorization.credential_configuration_id())
        {
            Ok(CredentialAuthorizationDecision::Authorized(authorization))
        } else {
            Ok(CredentialAuthorizationDecision::InsufficientAuthorization)
        }
    }

    fn authorize_deferred_credential_request(
        &self,
        token: &str,
        _: &str,
    ) -> OAuthHttpResult<IssuanceAuthorization> {
        // The resolver's atomic claim supplies the transaction ownership check.
        grant(token)
    }
}

struct UnusedProviders;

impl ProofVerifier for UnusedProviders {
    fn verify(&self, _: &Proofs, _: &ProofVerificationContext) -> IssuerResult<VerifiedProofSet> {
        Err(unavailable(()))
    }
}

struct ImmediateProvider;

impl CredentialIssuer for ImmediateProvider {
    fn issue(
        &self,
        _: &IssuanceAuthorization,
        _: &CredentialRequest,
        _: &CredentialSelector,
        _: Option<&VerifiedProofSet>,
    ) -> IssuerResult<IssuanceOutcome> {
        ready_response().map(IssuanceOutcome::Immediate)
    }
}

fn ready_response() -> IssuerResult<CredentialResponse> {
    CredentialResponse::immediate(
        vec![CredentialEnvelope::compact("credential-payload".to_owned())],
        None,
    )
    .map_err(unavailable)
}

impl CredentialResponseEncryptor for UnusedProviders {
    fn validate_parameters(&self, _: &CredentialResponseEncryption) -> IssuerResult<()> {
        Err(unavailable(()))
    }

    fn encrypt_response(
        &self,
        _: &CredentialResponse,
        _: &CredentialResponseEncryption,
    ) -> IssuerResult<EncryptedCredentialResponse> {
        Err(unavailable(()))
    }
}

impl NotificationHandler for UnusedProviders {
    fn handle_notification(&self, _: &NotificationRequest) -> IssuerResult<()> {
        Err(unavailable(()))
    }
}

struct DatabaseControl {
    executable: String,
    data: String,
    log: String,
}

impl DatabaseControl {
    fn from_environment() -> IssuerResult<Self> {
        let executable = std::env::var("DEFERRED_TEST_PG_CTL").map_err(unavailable)?;
        let data = std::env::var("DEFERRED_TEST_PG_DATA").map_err(unavailable)?;
        if !Path::new(&data)
            .join(".deferred-integration-database")
            .is_file()
        {
            return Err(unavailable(()));
        }
        let log = std::env::var("DEFERRED_TEST_PG_LOG").map_err(unavailable)?;
        Ok(Self {
            executable,
            data,
            log,
        })
    }

    fn run(&self, args: &[&str]) -> IssuerResult<()> {
        let status = Command::new(&self.executable)
            .args(["-D", &self.data])
            .args(args)
            .status()
            .map_err(unavailable)?;
        if !ExitStatus::success(&status) {
            return Err(unavailable(()));
        }
        Ok(())
    }
}

fn unavailable<T>(_: T) -> IssuerError {
    IssuerError::new(IssuerStatus::StorageUnavailable)
}
