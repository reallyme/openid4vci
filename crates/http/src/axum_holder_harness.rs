// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! OIDF conformance Wallet conformance harness HTTP adapter.
//!
//! The OpenID Foundation wallet-role plans need a reachable endpoint that can
//! receive Credential Offer launches. This module is a conformance control
//! plane only: it validates launch shape through the OpenID4VCI Wallet and wire-type
//! parser and records opaque session state for a flow driver. Token exchange,
//! credential storage, user consent, and platform key handling stay above this
//! crate in wallet-core or identity.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::State;
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, Request};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as pb;
use openid4vci_proto::holder_harness_routes::{
    GET_HEALTH, GET_LATEST_SESSION, INITIATE_WALLET, LAUNCH_OFFER, RESET_SESSIONS,
};
use openid4vci_proto_codec::OpenId4VciProtoJson;
use reallyme_crypto::operations::constant_time::equal as constant_time_equal;
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::{
    media_type::{media_type_matches, single_content_type},
    parse_holder_offer::{
        decode_harness_request, parse_offer_launch, proto_offer_uri, summarize_offer,
        wallet_initiation_uri, ParsedHarnessOffer, OFFER_URI_BASE,
    },
    read_http_body::read_http_body,
    respond_holder_harness::{reply, Problem, APPLICATION_PROTOBUF},
    HolderHarnessFlowDriver, HolderHarnessFlowOutcome, HolderHarnessFlowRequest,
};

const DEFAULT_HARNESS_MAX_BODY_BYTES: usize = 64 * 1024;
// Keep custom deployments free to lower the body limit without permitting a
// configuration mistake to expand the public attack surface above the audited
// protocol-envelope ceiling.
const MAX_HARNESS_BODY_BYTES: usize = DEFAULT_HARNESS_MAX_BODY_BYTES;
const FORM_URLENCODED: &str = "application/x-www-form-urlencoded";
const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;
const MAX_CONTROL_TOKEN_BYTES: usize = 256;
const BEARER_PREFIX: &str = "Bearer ";
const MAX_CONCURRENT_BLOCKING_FLOWS: usize = 8;

/// Construction errors for the OpenID4VCI Wallet conformance harness.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum HolderHarnessError {
    /// Request body limit must be positive and within the audited ceiling.
    #[error("invalid_body_limit")]
    InvalidBodyLimit,
}

/// Construction errors for the Wallet conformance harness control plane.
#[derive(Debug, thiserror::Error, Clone, Copy, PartialEq, Eq)]
pub enum HolderHarnessControlError {
    /// Control-plane bearer token must be non-empty and bounded.
    #[error("invalid_control_token")]
    InvalidControlToken,
}

/// Return the audited upper bound for Wallet conformance harness request bodies.
///
/// Deployment adapters consume this value instead of duplicating it so a
/// protocol hardening change cannot leave a composed host advertising a wider
/// boundary that the protocol adapter will reject at startup.
#[must_use]
pub const fn holder_harness_max_body_bytes() -> usize {
    MAX_HARNESS_BODY_BYTES
}

/// Shared Axum state for the OIDF Wallet conformance harness.
#[derive(Clone)]
pub struct HolderHarnessState {
    inner: Arc<Mutex<HolderHarnessMemory>>,
    flow_driver: Option<Arc<dyn HolderHarnessFlowDriver>>,
    control_token: Option<Arc<SecretString>>,
    max_body_bytes: usize,
    flow_permits: Arc<Semaphore>,
}

impl HolderHarnessState {
    /// Create Wallet conformance harness state using the default request body limit.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HolderHarnessMemory::default())),
            flow_driver: None,
            control_token: None,
            max_body_bytes: DEFAULT_HARNESS_MAX_BODY_BYTES,
            flow_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_BLOCKING_FLOWS)),
        }
    }

    /// Create Wallet conformance harness state using an explicit request body limit.
    pub fn with_max_body_bytes(max_body_bytes: usize) -> Result<Self, HolderHarnessError> {
        if max_body_bytes == 0 || max_body_bytes > MAX_HARNESS_BODY_BYTES {
            return Err(HolderHarnessError::InvalidBodyLimit);
        }

        Ok(Self {
            inner: Arc::new(Mutex::new(HolderHarnessMemory::default())),
            flow_driver: None,
            control_token: None,
            max_body_bytes,
            flow_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_BLOCKING_FLOWS)),
        })
    }

    /// Attach a composed wallet flow driver behind a required control token.
    ///
    /// A driver can cause network requests and credential operations. Requiring
    /// its authorization secret in the same construction step prevents a host
    /// from accidentally exposing that capability through public launch routes.
    pub fn with_flow_driver<D>(
        mut self,
        flow_driver: D,
        control_token: SecretString,
    ) -> Result<Self, HolderHarnessControlError>
    where
        D: HolderHarnessFlowDriver + 'static,
    {
        validate_control_token(&control_token)?;
        self.flow_driver = Some(Arc::new(flow_driver));
        self.control_token = Some(Arc::new(control_token));
        Ok(self)
    }

    /// Enables the session-inspection and reset control endpoints.
    ///
    /// Without this explicit secret, those endpoints remain unavailable. The
    /// Credential Offer launch endpoints stay public because they are protocol
    /// callbacks exercised by the OIDF wallet-role conformance suite.
    pub fn with_control_token(
        mut self,
        token: SecretString,
    ) -> Result<Self, HolderHarnessControlError> {
        validate_control_token(&token)?;
        self.control_token = Some(Arc::new(token));
        Ok(self)
    }

    fn authorize_control(&self, headers: &HeaderMap) -> Result<(), Problem> {
        let expected = self.control_token.as_ref().ok_or(Problem::NotFound)?;
        let mut values = headers.get_all(AUTHORIZATION).iter();
        let supplied = values
            .next()
            .ok_or(Problem::Unauthorized)?
            .to_str()
            .map_err(|_| Problem::Unauthorized)?;
        if values.next().is_some() {
            return Err(Problem::Unauthorized);
        }
        let supplied = supplied
            .strip_prefix(BEARER_PREFIX)
            .ok_or(Problem::Unauthorized)?;
        if !constant_time_equal(supplied.as_bytes(), expected.expose_secret().as_bytes()) {
            return Err(Problem::Unauthorized);
        }
        Ok(())
    }

    fn authorize_flow_launch(&self, headers: &HeaderMap) -> Result<(), Problem> {
        if self.flow_driver.is_some() {
            self.authorize_control(headers)
        } else {
            Ok(())
        }
    }

    fn record(
        &self,
        offer: ParsedHarnessOffer,
        flow: Option<HolderHarnessFlowOutcome>,
    ) -> Result<pb::HolderHarnessOfferSession, Problem> {
        let mut inner = self.inner.lock().map_err(|_| Problem::ServerError)?;
        inner.record(offer, flow)
    }

    async fn drive_flow(
        &self,
        launch_uri: &str,
        idempotency_key: &str,
    ) -> Result<Option<HolderHarnessFlowOutcome>, Problem> {
        let Some(flow_driver) = self.flow_driver.as_ref() else {
            return Ok(None);
        };
        let flow_driver = Arc::clone(flow_driver);
        let request = HolderHarnessFlowRequest::from_validated_launch(
            launch_uri.to_owned(),
            idempotency_key.to_owned(),
        );
        // Do not create an attacker-controlled, unbounded waiter queue behind
        // the bounded blocking pool. Excess public launches fail closed and
        // can be retried by the conformance driver.
        let permit = Arc::clone(&self.flow_permits)
            .try_acquire_owned()
            .map_err(|_| Problem::ServiceUnavailable)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            flow_driver.drive_offer_launch(&request)
        })
        .await
        .map_err(|_| Problem::ServerError)?
        .map(Some)
        .map_err(|error| Problem::WalletFlowFailed(error.reason()))
    }

    fn has_flow_driver(&self) -> bool {
        self.flow_driver.is_some()
    }

    fn latest(&self) -> Result<Option<pb::HolderHarnessOfferSession>, Problem> {
        let inner = self.inner.lock().map_err(|_| Problem::ServerError)?;
        Ok(inner.latest.clone())
    }

    fn reset(&self) -> Result<(), Problem> {
        let mut inner = self.inner.lock().map_err(|_| Problem::ServerError)?;
        inner.reset();
        Ok(())
    }
}

impl Default for HolderHarnessState {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Default)]
struct HolderHarnessMemory {
    next_session_id: u64,
    latest: Option<pb::HolderHarnessOfferSession>,
}

impl HolderHarnessMemory {
    fn record(
        &mut self,
        offer: ParsedHarnessOffer,
        flow: Option<HolderHarnessFlowOutcome>,
    ) -> Result<pb::HolderHarnessOfferSession, Problem> {
        let session_id = self.next_session_id;
        let next_session_id = session_id.checked_add(1).ok_or(Problem::ServerError)?;
        let record = summarize_offer(session_id, offer, flow)?;
        self.next_session_id = next_session_id;
        self.latest = Some(record.clone());
        Ok(record)
    }

    fn reset(&mut self) {
        self.latest = None;
    }
}

/// Create an Axum router exposing the OpenID4VCI OIDF Wallet conformance harness.
pub fn holder_harness_router(state: HolderHarnessState) -> Router {
    Router::new()
        .route(GET_HEALTH, post(handle_health))
        .route(LAUNCH_OFFER, post(handle_launch_rpc))
        .route(INITIATE_WALLET, post(handle_wallet_initiation))
        .route(GET_LATEST_SESSION, post(handle_latest))
        .route(RESET_SESSIONS, post(handle_reset))
        .route("/healthz", get(handle_probe))
        .route(
            "/oidf/wallet/credential-offer",
            get(handle_offer_get).post(handle_offer_post),
        )
        .with_state(state)
}

async fn handle_probe(State(state): State<HolderHarnessState>) -> Response {
    reply(Ok(health(&state)))
}

async fn handle_health(
    State(state): State<HolderHarnessState>,
    request: Request<Body>,
) -> Response {
    reply(
        async {
            read_rpc_request::<pb::GetHealthRequest>(request, state.max_body_bytes).await?;
            Ok(health(&state))
        }
        .await,
    )
}

fn health(state: &HolderHarnessState) -> pb::GetHealthResponse {
    pb::GetHealthResponse {
        composed_flow_driver_enabled: state.has_flow_driver(),
        contract_version: pb::HolderHarnessContractVersion::V1.into(),
    }
}

async fn handle_offer_get(
    State(state): State<HolderHarnessState>,
    request: Request<Body>,
) -> Response {
    let (parts, _) = request.into_parts();
    reply(
        async move {
            let key = launch_key(&state, &parts.headers)?;
            let query = parts.uri.query().ok_or(Problem::InvalidRequest)?;
            if query.len() > state.max_body_bytes {
                return Err(Problem::PayloadTooLarge);
            }
            let uri = [OFFER_URI_BASE, "?", query].concat();
            let session = handle_offer_launch(&state, uri, key).await?;
            Ok(pb::LaunchOfferResponse {
                session: session.into(),
            })
        }
        .await,
    )
}

async fn handle_offer_post(
    State(state): State<HolderHarnessState>,
    request: Request<Body>,
) -> Response {
    reply(
        async {
            let key = launch_key(&state, request.headers())?;
            require_media_type(request.headers(), FORM_URLENCODED)?;
            let body = read_body_bytes(request, state.max_body_bytes).await?;
            let form = core::str::from_utf8(&body).map_err(|_| Problem::InvalidRequest)?;
            let uri = [OFFER_URI_BASE, "?", form].concat();
            drop(body);
            let session = handle_offer_launch(&state, uri, key).await?;
            Ok(pb::LaunchOfferResponse {
                session: session.into(),
            })
        }
        .await,
    )
}

async fn handle_launch_rpc(
    State(state): State<HolderHarnessState>,
    request: Request<Body>,
) -> Response {
    reply(
        async {
            state.authorize_control(request.headers())?;
            let key = parse_idempotency_key(request.headers())?;
            let input = read_rpc_request(request, state.max_body_bytes).await?;
            let session = handle_offer_launch(&state, proto_offer_uri(input)?, key).await?;
            Ok(pb::LaunchOfferResponse {
                session: session.into(),
            })
        }
        .await,
    )
}

async fn handle_wallet_initiation(
    State(state): State<HolderHarnessState>,
    request: Request<Body>,
) -> Response {
    reply(
        async {
            state.authorize_control(request.headers())?;
            let key = parse_idempotency_key(request.headers())?;
            let input = read_rpc_request(request, state.max_body_bytes).await?;
            let session = handle_offer_launch(&state, wallet_initiation_uri(input)?, key).await?;
            Ok(pb::InitiateWalletResponse {
                session: session.into(),
            })
        }
        .await,
    )
}

fn launch_key(
    state: &HolderHarnessState,
    headers: &HeaderMap,
) -> Result<Zeroizing<String>, Problem> {
    state.authorize_flow_launch(headers)?;
    parse_idempotency_key(headers)
}

fn validate_control_token(token: &SecretString) -> Result<(), HolderHarnessControlError> {
    let token_len = token.expose_secret().len();
    if token_len == 0 || token_len > MAX_CONTROL_TOKEN_BYTES {
        return Err(HolderHarnessControlError::InvalidControlToken);
    }
    Ok(())
}

async fn handle_latest(
    State(state): State<HolderHarnessState>,
    request: Request<Body>,
) -> Response {
    reply(
        async {
            state.authorize_control(request.headers())?;
            read_rpc_request::<pb::GetLatestSessionRequest>(request, state.max_body_bytes).await?;
            let session = state.latest()?.ok_or(Problem::NotFound)?;
            Ok(pb::GetLatestSessionResponse {
                session: session.into(),
            })
        }
        .await,
    )
}

async fn handle_reset(State(state): State<HolderHarnessState>, request: Request<Body>) -> Response {
    reply(
        async {
            state.authorize_control(request.headers())?;
            read_rpc_request::<pb::ResetSessionsRequest>(request, state.max_body_bytes).await?;
            state.reset()?;
            Ok(pb::ResetSessionsResponse::default())
        }
        .await,
    )
}

async fn handle_offer_launch(
    state: &HolderHarnessState,
    launch_uri: String,
    idempotency_key: Zeroizing<String>,
) -> Result<pb::HolderHarnessOfferSession, Problem> {
    // Credential Offer URIs can contain pre-authorized codes.
    let launch_uri = Zeroizing::new(launch_uri);
    let parsed = parse_offer_launch(&launch_uri)?;
    let flow = state.drive_flow(&launch_uri, &idempotency_key).await?;
    state.record(parsed, flow)
}

async fn read_rpc_request<M: OpenId4VciProtoJson>(
    request: Request<Body>,
    limit: usize,
) -> Result<M, Problem> {
    require_media_type(request.headers(), APPLICATION_PROTOBUF)?;
    let body = read_body_bytes(request, limit).await?;
    decode_harness_request(&body)
}

fn require_media_type(headers: &HeaderMap, expected: &str) -> Result<(), Problem> {
    if single_content_type(headers).is_some_and(|value| media_type_matches(value, expected)) {
        Ok(())
    } else {
        Err(Problem::UnsupportedMediaType)
    }
}

fn parse_idempotency_key(headers: &HeaderMap) -> Result<Zeroizing<String>, Problem> {
    let mut values = headers.get_all(IDEMPOTENCY_KEY_HEADER).iter();
    let value = values.next().ok_or(Problem::InvalidRequest)?;
    if values.next().is_some() {
        return Err(Problem::InvalidRequest);
    }
    let text = value.to_str().map_err(|_| Problem::InvalidRequest)?;
    if text.is_empty()
        || text.len() > MAX_IDEMPOTENCY_KEY_BYTES
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(Problem::InvalidRequest);
    }
    Ok(Zeroizing::new(text.to_owned()))
}

async fn read_body_bytes(
    request: Request<Body>,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, Problem> {
    read_http_body(request.into_body(), limit)
        .await
        .map_err(|_| Problem::PayloadTooLarge)
}

#[path = "tests/axum_holder_harness_tests.rs"]
#[cfg(test)]
mod axum_holder_harness_tests;
