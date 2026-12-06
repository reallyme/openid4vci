// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Exercises deferred issuance, claim authorization and expiry at the HTTP boundary.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use axum::Router;
use openid4vci_http::{
    issuer_router, AccessTokenValidator, AxumIssuerState, Clock, CredentialAuthorizationDecision,
    OAuthHttpError, OAuthHttpErrorReason, OAuthHttpResult, ValidatedAccessToken,
};
use openid4vci_issuer::{
    CredentialIssuer, DeferredIssuance, DeferredIssuer, DeferredResolution, DeferredStore,
    InMemoryDeferredStore, IssuanceAuthorization, IssuanceOutcome, IssuedCredential, IssuerError,
    IssuerResult, IssuerStatus, PassThroughCredentialEncoder, VerifiedProofSet,
};
use openid4vci_types::{
    CredentialFormat, CredentialRequest, CredentialResponse, CredentialSelector,
};
use serde_json::{json, Value};
use tower::ServiceExt;

use super::exercise_axum_issuer::{parts, response_body, RouteTestError};

#[path = "deferred_replay_tests.rs"]
mod replay_tests;

const CONFIGURATION: &str = "pid";
const CLIENT: &str = "wallet";
const OWNER_GRANT: &str = "grant-one";
const OWNER_TOKEN: &str = "owner-token";
const OTHER_TOKEN: &str = "other-token";
const OWNER_CLAIM: &str = "owner-claim";
const CONCURRENT_CLAIM: &str = "concurrent-claim";
const EXPIRES_AT: &str = "expires-at";
const OTHER_TRANSACTION: &str = "different-transaction";
const INITIAL_DEFERRED_TRANSACTION_ID: &str = "initial-deferred-transaction";
const POLL_INTERVAL_SECONDS: u64 = 5;
const START: i64 = 10;
const DEADLINE: i64 = 20;

pub(super) async fn assert_initial_deferral() -> Result<(), RouteTestError> {
    let mut configuration = parts()?;
    configuration.credential_issuer = Arc::new(PendingCredentialIssuer);
    let state = AxumIssuerState::new(configuration).map_err(|_| RouteTestError::State)?;

    let response = super::post_credential_request_for_issuance(state).await?;
    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(
        response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    let body = response_body(response).await?;
    assert_eq!(
        serde_json::from_str::<Value>(&body).map_err(|_| RouteTestError::Json)?,
        json!({
            "transaction_id": INITIAL_DEFERRED_TRANSACTION_ID,
            "interval": POLL_INTERVAL_SECONDS,
        })
    );
    Ok(())
}

struct PendingCredentialIssuer;

impl CredentialIssuer for PendingCredentialIssuer {
    fn issue(
        &self,
        _authorization: &IssuanceAuthorization,
        _request: &CredentialRequest,
        _selector: &CredentialSelector,
        _verified_proofs: Option<&VerifiedProofSet>,
    ) -> IssuerResult<IssuanceOutcome> {
        CredentialResponse::deferred(
            INITIAL_DEFERRED_TRANSACTION_ID.to_owned(),
            POLL_INTERVAL_SECONDS,
        )
        .map(IssuanceOutcome::Deferred)
        .map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))
    }
}

#[tokio::test]
async fn pending_deferred_poll_preserves_request_transaction_id() -> Result<(), RouteTestError> {
    let response = poll(pending_router(OWNER_CLAIM)?, OWNER_TOKEN, OWNER_CLAIM).await?;
    assert_eq!(
        response,
        (
            StatusCode::ACCEPTED,
            json!({"transaction_id": OWNER_CLAIM, "interval": POLL_INTERVAL_SECONDS}),
        )
    );
    Ok(())
}

#[tokio::test]
async fn pending_deferred_poll_rejects_mismatched_transaction_id() -> Result<(), RouteTestError> {
    let response = poll(pending_router(OTHER_TRANSACTION)?, OWNER_TOKEN, OWNER_CLAIM).await?;
    assert_eq!(
        response,
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error": "invalid_credential_request"}),
        )
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deferred_claims_require_the_owner_and_are_single_use_until_expiry(
) -> Result<(), RouteTestError> {
    let store = Arc::new(InMemoryDeferredStore::new());
    let now = u64::try_from(START).map_err(|_| RouteTestError::State)?;
    let expiry = u64::try_from(DEADLINE).map_err(|_| RouteTestError::State)?;
    for transaction in [OWNER_CLAIM, CONCURRENT_CLAIM, EXPIRES_AT] {
        store
            .put(transaction, deferred_record()?, now, expiry)
            .map_err(|_| RouteTestError::State)?;
    }
    let clock = Arc::new(TestTime(AtomicI64::new(START)));
    let resolver = Arc::new(ReadyResolver {
        store,
        clock: clock.clone(),
        pending: AtomicBool::new(false),
        calls: AtomicUsize::new(0),
        claims: AtomicUsize::new(0),
    });
    let mut configuration = parts()?;
    configuration.access_token_validator = Arc::new(GrantValidator);
    configuration.clock = clock.clone();
    configuration.deferred_issuer = resolver.clone();
    let router =
        issuer_router(AxumIssuerState::new(configuration).map_err(|_| RouteTestError::State)?);

    let denied = poll(router.clone(), OTHER_TOKEN, OWNER_CLAIM).await?;
    assert_eq!(denied.0, StatusCode::FORBIDDEN);
    assert_eq!(denied.1.get("error"), Some(&json!("insufficient_scope")));
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    let owned = poll(router.clone(), OWNER_TOKEN, OWNER_CLAIM).await?;
    assert_eq!(owned.0, StatusCode::OK);

    // Release both requests together on separate runtime workers.
    let start = Arc::new(Barrier::new(2));
    let first = tokio::spawn(concurrent_poll(router.clone(), start.clone()));
    let second = tokio::spawn(concurrent_poll(router.clone(), start));
    let first = first.await.map_err(|_| RouteTestError::Response)??;
    let second = second.await.map_err(|_| RouteTestError::Response)??;
    let (winner, loser) = if first.0 == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(winner.0, StatusCode::OK);
    assert_invalid_transaction(loser);

    assert_invalid_transaction(poll(router.clone(), OWNER_TOKEN, OWNER_CLAIM).await?);
    clock.0.store(DEADLINE, Ordering::SeqCst);
    assert_invalid_transaction(poll(router, OWNER_TOKEN, EXPIRES_AT).await?);
    Ok(())
}

fn pending_router(response_transaction_id: &'static str) -> Result<Router, RouteTestError> {
    let mut configuration = parts()?;
    configuration.access_token_validator = Arc::new(GrantValidator);
    configuration.deferred_issuer = Arc::new(PendingResolver(response_transaction_id));
    AxumIssuerState::new(configuration)
        .map(issuer_router)
        .map_err(|_| RouteTestError::State)
}

struct PendingResolver(&'static str);

impl DeferredIssuer for PendingResolver {
    fn resolve_deferred(
        &self,
        _authorization: &IssuanceAuthorization,
        _transaction: &str,
    ) -> IssuerResult<DeferredResolution> {
        let response = CredentialResponse::deferred(self.0.to_owned(), POLL_INTERVAL_SECONDS)
            .map_err(|_| IssuerError::new(IssuerStatus::EncodingFailed))?;
        Ok(DeferredResolution::new(IssuanceOutcome::Deferred(response)))
    }
}

async fn concurrent_poll(
    router: Router,
    start: Arc<Barrier>,
) -> Result<(StatusCode, Value), RouteTestError> {
    tokio::task::spawn_blocking(move || start.wait())
        .await
        .map_err(|_| RouteTestError::Response)?;
    poll(router, OWNER_TOKEN, CONCURRENT_CLAIM).await
}

fn assert_invalid_transaction(response: (StatusCode, Value)) {
    assert_eq!(response.0, StatusCode::BAD_REQUEST);
    assert_eq!(
        response.1.get("error"),
        Some(&json!("invalid_transaction_id"))
    );
}

async fn poll(
    router: Router,
    token: &str,
    transaction: &str,
) -> Result<(StatusCode, Value), RouteTestError> {
    let request = Request::builder()
        .method("POST")
        .uri("/deferred_credential")
        .header(AUTHORIZATION, ["Bearer ", token].concat())
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"transaction_id": transaction}).to_string(),
        ))
        .map_err(|_| RouteTestError::Request)?;
    let response = router
        .oneshot(request)
        .await
        .map_err(|_| RouteTestError::Response)?;
    let status = response.status();
    let body = response_body(response).await?;
    let value = serde_json::from_str(&body).map_err(|_| RouteTestError::Json)?;
    Ok((status, value))
}

struct GrantValidator;

impl AccessTokenValidator for GrantValidator {
    fn validate_access_token(&self, token: &str) -> OAuthHttpResult<ValidatedAccessToken> {
        if matches!(token, OWNER_TOKEN | OTHER_TOKEN) {
            // The two grants share the same OAuth client.
            ValidatedAccessToken::new(CLIENT.to_owned(), None)
        } else {
            Err(OAuthHttpError::new(OAuthHttpErrorReason::InvalidClient))
        }
    }

    fn authorize_credential_request(
        &self,
        _token: &str,
        _selector: &CredentialSelector,
    ) -> OAuthHttpResult<CredentialAuthorizationDecision> {
        Ok(CredentialAuthorizationDecision::InsufficientAuthorization)
    }

    fn authorize_deferred_credential_request(
        &self,
        token: &str,
        transaction: &str,
    ) -> OAuthHttpResult<IssuanceAuthorization> {
        if token != OWNER_TOKEN
            || !matches!(transaction, OWNER_CLAIM | CONCURRENT_CLAIM | EXPIRES_AT)
        {
            return Err(OAuthHttpError::new(
                OAuthHttpErrorReason::InsufficientAuthorization,
            ));
        }
        IssuanceAuthorization::new(CONFIGURATION.to_owned(), OWNER_GRANT.to_owned(), [1; 32])
            .and_then(|authorization| authorization.with_client_id(CLIENT.to_owned()))
            .map_err(|_| OAuthHttpError::new(OAuthHttpErrorReason::InvalidRequest))
    }
}

struct TestTime(AtomicI64);

impl Clock for TestTime {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct ReadyResolver {
    store: Arc<InMemoryDeferredStore>,
    clock: Arc<TestTime>,
    pending: AtomicBool,
    calls: AtomicUsize,
    claims: AtomicUsize,
}

impl DeferredIssuer for ReadyResolver {
    fn resolve_deferred(
        &self,
        authorization: &IssuanceAuthorization,
        transaction: &str,
    ) -> IssuerResult<DeferredResolution> {
        assert_eq!(authorization.subject_handle(), OWNER_GRANT);
        assert_eq!(authorization.client_id(), Some(CLIENT));
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.pending.load(Ordering::SeqCst) {
            let response = CredentialResponse::deferred(transaction.to_owned(), 1)
                .map_err(|_| IssuerError::new(IssuerStatus::InvalidTransaction))?;
            return Ok(DeferredResolution::new(IssuanceOutcome::Deferred(response)));
        }
        let now = u64::try_from(self.clock.now_unix())
            .map_err(|_| IssuerError::new(IssuerStatus::InvalidTransaction))?;
        let record = self.store.take(transaction, now)?;
        self.claims.fetch_add(1, Ordering::SeqCst);
        let response = record.encode_response(
            &PassThroughCredentialEncoder::new(CredentialFormat::SdJwtVc),
            None,
        )?;
        Ok(DeferredResolution::new(IssuanceOutcome::Immediate(
            response,
        )))
    }
}

fn deferred_record() -> Result<DeferredIssuance, RouteTestError> {
    let credential = IssuedCredential::new(CredentialFormat::SdJwtVc, json!("credential"))
        .map_err(|_| RouteTestError::State)?;
    DeferredIssuance::new(
        CredentialRequest {
            credential_configuration_id: Some(CONFIGURATION.to_owned()),
            credential_identifier: None,
            proofs: None,
            credential_response_encryption: None,
            reallyme_zk_v1_issuance: None,
        },
        vec![credential],
    )
    .map_err(|_| RouteTestError::State)
}
