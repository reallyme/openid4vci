// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

#![allow(clippy::expect_used)]

use axum::body::Body;
use axum::http::header::{ACCEPT, CONTENT_TYPE};
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Router;
use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as pb;
use openid4vci_proto::holder_harness_routes::{
    GET_HEALTH, GET_LATEST_SESSION, INITIATE_WALLET, LAUNCH_OFFER, RESET_SESSIONS,
};
use openid4vci_proto_codec::{decode_proto, encode_proto, OpenId4VciProtoJson};
use secrecy::SecretString;
use tower::ServiceExt;

use crate::{
    holder_harness_max_body_bytes, holder_harness_router, HolderHarnessFlowDriver,
    HolderHarnessFlowError, HolderHarnessFlowErrorReason, HolderHarnessFlowOutcome,
    HolderHarnessFlowRequest, HolderHarnessProtocolRejectionReason, HolderHarnessState,
};

const IDEMPOTENCY_KEY: &str = "oidf-module-1";
const CONTROL_TOKEN: &str = "local-control-token-with-sufficient-entropy";

fn controlled_state() -> HolderHarnessState {
    HolderHarnessState::new()
        .with_control_token(SecretString::from(CONTROL_TOKEN.to_owned()))
        .expect("bounded control token is valid")
}

fn driven_state<D>(driver: D) -> HolderHarnessState
where
    D: HolderHarnessFlowDriver + 'static,
{
    HolderHarnessState::new()
        .with_flow_driver(driver, SecretString::from(CONTROL_TOKEN.to_owned()))
        .expect("bounded control token is valid")
}

#[test]
fn holder_harness_rejects_unbounded_body_configuration() {
    assert_eq!(holder_harness_max_body_bytes(), 64 * 1024);
    assert!(HolderHarnessState::with_max_body_bytes(0).is_err());
    assert!(HolderHarnessState::with_max_body_bytes(64 * 1024).is_ok());
    assert!(HolderHarnessState::with_max_body_bytes((64 * 1024) + 1).is_err());
}

#[test]
fn holder_flow_request_debug_redacts_offer_and_idempotency_values() {
    let request = HolderHarnessFlowRequest::new(
        "openid-credential-offer://?credential_offer=secret-offer".to_owned(),
        "secret-idempotency-key".to_owned(),
    )
    .expect("bounded request is valid");
    let debug = format!("{request:?}");

    assert!(!debug.contains("secret-offer"));
    assert!(!debug.contains("secret-idempotency-key"));
}

struct AcceptFlowDriver;

impl HolderHarnessFlowDriver for AcceptFlowDriver {
    fn drive_offer_launch(
        &self,
        request: &HolderHarnessFlowRequest,
    ) -> Result<HolderHarnessFlowOutcome, HolderHarnessFlowError> {
        if !request
            .credential_offer_launch_uri()
            .starts_with("openid-credential-offer://?")
            || request.idempotency_key() != IDEMPOTENCY_KEY
        {
            return Err(HolderHarnessFlowError::new(
                HolderHarnessFlowErrorReason::LaunchRejected,
            ));
        }
        Ok(HolderHarnessFlowOutcome::credential_stored())
    }
}

struct RejectFlowDriver;

struct ProtocolRejectFlowDriver;

impl HolderHarnessFlowDriver for ProtocolRejectFlowDriver {
    fn drive_offer_launch(
        &self,
        _request: &HolderHarnessFlowRequest,
    ) -> Result<HolderHarnessFlowOutcome, HolderHarnessFlowError> {
        Ok(HolderHarnessFlowOutcome::protocol_rejected(
            HolderHarnessProtocolRejectionReason::AuthorizationStateMismatch,
        ))
    }
}

impl HolderHarnessFlowDriver for RejectFlowDriver {
    fn drive_offer_launch(
        &self,
        _request: &HolderHarnessFlowRequest,
    ) -> Result<HolderHarnessFlowOutcome, HolderHarnessFlowError> {
        Err(HolderHarnessFlowError::new(
            HolderHarnessFlowErrorReason::CredentialRequestFailed,
        ))
    }
}

const PROTOBUF: &str = "application/protobuf";
const OFFER_CALLBACK: &str = "/oidf/wallet/credential-offer";
const OFFER_FORM: &str =
    "credential_offer_uri=https%3A%2F%2Fissuer.example%2Foffers%2Fprivate-code";
// The Python runner exercises the same bytes against the compiled descriptor.
const INITIATION_PROTOBUF: &[u8] = b"\x0a\x16https://issuer.example\x12\x03pid";

fn launch_request(path: &str) -> axum::http::request::Builder {
    Request::post(path)
        .header(AUTHORIZATION, format!("Bearer {CONTROL_TOKEN}"))
        .header("Idempotency-Key", IDEMPOTENCY_KEY)
        .header(CONTENT_TYPE, PROTOBUF)
}

fn control_request(path: &str) -> axum::http::request::Builder {
    Request::post(path)
        .header(AUTHORIZATION, format!("Bearer {CONTROL_TOKEN}"))
        .header(CONTENT_TYPE, PROTOBUF)
}

fn initiation() -> Request<Body> {
    launch_request(INITIATE_WALLET)
        .body(Body::from(INITIATION_PROTOBUF))
        .expect("request builds")
}

async fn send(app: &Router, request: Request<Body>) -> Response {
    app.clone().oneshot(request).await.expect("route responds")
}

async fn message<M: OpenId4VciProtoJson>(response: Response, status: StatusCode) -> M {
    assert_eq!(response.status(), status);
    assert_eq!(response.headers()[CONTENT_TYPE], PROTOBUF);
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .expect("response body is bounded");
    decode_proto(&body).expect("response matches its schema")
}

async fn assert_problem(
    response: Response,
    status: StatusCode,
    expected: pb::HolderHarnessProblemKind,
) {
    let problem: pb::HolderHarnessProblem = message(response, status).await;
    assert_eq!(
        problem.failure,
        Some(pb::holder_harness_problem::Failure::Control(
            expected.into()
        ))
    );
}

#[tokio::test]
async fn protobuf_initiation_returns_generated_session_and_latest_record() {
    let app = holder_harness_router(driven_state(AcceptFlowDriver));
    let initiated: pb::InitiateWalletResponse =
        message(send(&app, initiation()).await, StatusCode::OK).await;
    let session = initiated.session.as_option().expect("session returned");
    let offer = session
        .offer
        .as_ref()
        .and_then(|offer| match offer {
            pb::holder_harness_offer_session::Offer::Inline(offer) => Some(offer),
            pb::holder_harness_offer_session::Offer::Reference(_) => None,
        })
        .expect("expected the inline summary");
    assert_eq!(offer.credential_configuration_count, 1);
    assert!(offer.authorization_code_grant_present);
    assert_eq!(
        session
            .flow
            .as_option()
            .expect("terminal flow")
            .status
            .as_known(),
        Some(pb::HolderHarnessFlowStatus::CredentialStored)
    );

    let request = control_request(GET_LATEST_SESSION)
        .body(Body::empty())
        .expect("request builds");
    let latest: pb::GetLatestSessionResponse =
        message(send(&app, request).await, StatusCode::OK).await;
    assert_eq!(latest.session.as_option(), Some(session));
}

#[tokio::test]
async fn standard_offer_callback_accepts_query_and_form_encoding() {
    let app = holder_harness_router(HolderHarnessState::new());
    let requests = [
        Request::get(format!("{OFFER_CALLBACK}?{OFFER_FORM}"))
            .header("Idempotency-Key", IDEMPOTENCY_KEY)
            .body(Body::empty())
            .expect("request builds"),
        Request::post(OFFER_CALLBACK)
            .header("Idempotency-Key", IDEMPOTENCY_KEY)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(OFFER_FORM))
            .expect("request builds"),
    ];
    for request in requests {
        let response: pb::LaunchOfferResponse =
            message(send(&app, request).await, StatusCode::OK).await;
        let session = response.session.as_option().expect("session returned");
        assert!(matches!(
            session.offer,
            Some(pb::holder_harness_offer_session::Offer::Reference(_))
        ));
        assert!(session.flow.as_option().is_none());
    }
}

#[tokio::test]
async fn protobuf_launch_projects_an_inline_offer_to_a_redacted_session() {
    let app = holder_harness_router(controlled_state());
    let body = encode_proto(&pb::LaunchOfferRequest {
        offer: Some(pb::launch_offer_request::Offer::CredentialOffer(Box::new(
            pb::CredentialOffer {
                credential_issuer: "https://issuer.example".into(),
                credential_configuration_ids: vec!["pid".into()].into(),
                grants: Default::default(),
            },
        ))),
    })
    .expect("request encodes");
    let request = launch_request(LAUNCH_OFFER)
        .body(Body::from(body.to_vec()))
        .expect("request builds");
    let response: pb::LaunchOfferResponse =
        message(send(&app, request).await, StatusCode::OK).await;
    assert!(matches!(
        response.session.as_option().and_then(|session| session.offer.as_ref()),
        Some(pb::holder_harness_offer_session::Offer::Inline(offer))
            if offer.credential_configuration_count == 1
    ));
}

#[tokio::test]
async fn protobuf_requests_reject_empty_malformed_duplicate_or_unknown_fields() {
    let app = holder_harness_router(driven_state(AcceptFlowDriver));
    for body in [
        Vec::new(),
        vec![0x0a, 0x02, 0x78],
        [INITIATION_PROTOBUF, b"\x12\x03pid"].concat(),
        [INITIATION_PROTOBUF, b"\x18\x01"].concat(),
        b"\x0a\x15http://issuer.example\x12\x03pid".to_vec(),
    ] {
        let request = launch_request(INITIATE_WALLET)
            .body(Body::from(body))
            .expect("request builds");
        assert_problem(
            send(&app, request).await,
            StatusCode::BAD_REQUEST,
            pb::HolderHarnessProblemKind::InvalidRequest,
        )
        .await;
    }
}

#[tokio::test]
async fn protobuf_launch_rejects_conflicting_oneof_fields() {
    let app = holder_harness_router(controlled_state());
    let request = launch_request(LAUNCH_OFFER)
        .body(Body::from(&b"\x0a\x01a\x12\x01b"[..]))
        .expect("request builds");
    assert_problem(
        send(&app, request).await,
        StatusCode::BAD_REQUEST,
        pb::HolderHarnessProblemKind::InvalidRequest,
    )
    .await;
}

#[tokio::test]
async fn protobuf_requests_reject_legacy_json_and_oversized_bodies() {
    let app = holder_harness_router(controlled_state());
    for path in [INITIATE_WALLET, LAUNCH_OFFER, OFFER_CALLBACK] {
        let json = Request::post(path)
            .header(AUTHORIZATION, format!("Bearer {CONTROL_TOKEN}"))
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .header("Idempotency-Key", IDEMPOTENCY_KEY)
            .body(Body::from("{}"))
            .expect("request builds");
        assert_problem(
            send(&app, json).await,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            pb::HolderHarnessProblemKind::UnsupportedMediaType,
        )
        .await;
    }
    let oversized = launch_request(INITIATE_WALLET)
        .body(Body::from(vec![0; holder_harness_max_body_bytes() + 1]))
        .expect("request builds");
    assert_problem(
        send(&app, oversized).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        pb::HolderHarnessProblemKind::PayloadTooLarge,
    )
    .await;
}

#[tokio::test]
async fn reports_flow_status_and_failures_with_generated_reasons() {
    let rejected = holder_harness_router(driven_state(ProtocolRejectFlowDriver));
    let response: pb::InitiateWalletResponse =
        message(send(&rejected, initiation()).await, StatusCode::OK).await;
    let flow = response
        .session
        .as_option()
        .and_then(|session| session.flow.as_option())
        .expect("terminal flow");
    assert_eq!(
        flow.status.as_known(),
        Some(pb::HolderHarnessFlowStatus::ProtocolRejected)
    );
    assert_eq!(
        flow.rejection_reason.as_known(),
        Some(pb::HolderHarnessRejectionReason::AuthorizationStateMismatch)
    );

    let failed = holder_harness_router(driven_state(RejectFlowDriver));
    let problem: pb::HolderHarnessProblem =
        message(send(&failed, initiation()).await, StatusCode::BAD_GATEWAY).await;
    assert_eq!(
        problem.failure,
        Some(pb::holder_harness_problem::Failure::Flow(
            pb::OpenId4VciErrorReason::HttpCredentialRequestFailed.into()
        ))
    );
}

#[tokio::test]
async fn health_rpc_and_probe_share_the_generated_response() {
    for (state, enabled) in [
        (HolderHarnessState::new(), false),
        (driven_state(AcceptFlowDriver), true),
    ] {
        let app = holder_harness_router(state);
        for request in [
            Request::get("/healthz")
                .body(Body::empty())
                .expect("request builds"),
            Request::post(GET_HEALTH)
                .header(CONTENT_TYPE, PROTOBUF)
                .body(Body::empty())
                .expect("request builds"),
        ] {
            let health: pb::GetHealthResponse =
                message(send(&app, request).await, StatusCode::OK).await;
            assert_eq!(health.composed_flow_driver_enabled, enabled);
            assert_eq!(
                health.contract_version.as_known(),
                Some(pb::HolderHarnessContractVersion::V1)
            );
        }
    }
}

#[tokio::test]
async fn reset_clears_the_session_and_rejects_unknown_request_fields() {
    let app = holder_harness_router(driven_state(AcceptFlowDriver));
    assert_eq!(send(&app, initiation()).await.status(), StatusCode::OK);
    let invalid = control_request(RESET_SESSIONS)
        .body(Body::from(&b"\x08\x01"[..]))
        .expect("request builds");
    assert_problem(
        send(&app, invalid).await,
        StatusCode::BAD_REQUEST,
        pb::HolderHarnessProblemKind::InvalidRequest,
    )
    .await;
    let latest = control_request(GET_LATEST_SESSION)
        .body(Body::empty())
        .expect("request builds");
    assert_eq!(send(&app, latest).await.status(), StatusCode::OK);

    let reset = control_request(RESET_SESSIONS)
        .body(Body::empty())
        .expect("request builds");
    let _: pb::ResetSessionsResponse = message(send(&app, reset).await, StatusCode::OK).await;
    let latest = control_request(GET_LATEST_SESSION)
        .body(Body::empty())
        .expect("request builds");
    assert_problem(
        send(&app, latest).await,
        StatusCode::NOT_FOUND,
        pb::HolderHarnessProblemKind::NotFound,
    )
    .await;
}

#[tokio::test]
async fn protected_routes_require_exact_nonduplicate_bearer_tokens() {
    let app = holder_harness_router(controlled_state());
    for token in [
        None,
        Some("Basic incorrect"),
        Some("bearer local-control-token-with-sufficient-entropy"),
        Some("Bearer  local-control-token-with-sufficient-entropy"),
        Some("Bearer local-control-token-with-sufficient-entropy "),
        Some("Bearer incorrect"),
    ] {
        let request = Request::post(GET_LATEST_SESSION).header(CONTENT_TYPE, PROTOBUF);
        let request = match token {
            Some(token) => request.header(AUTHORIZATION, token),
            None => request,
        };
        let response = send(&app, request.body(Body::empty()).expect("request builds")).await;
        assert_eq!(response.headers()[WWW_AUTHENTICATE], "Bearer");
        assert_problem(
            response,
            StatusCode::UNAUTHORIZED,
            pb::HolderHarnessProblemKind::Unauthorized,
        )
        .await;
    }
    let duplicate = control_request(RESET_SESSIONS)
        .header(AUTHORIZATION, format!("Bearer {CONTROL_TOKEN}"))
        .body(Body::empty())
        .expect("request builds");
    assert_problem(
        send(&app, duplicate).await,
        StatusCode::UNAUTHORIZED,
        pb::HolderHarnessProblemKind::Unauthorized,
    )
    .await;

    let disabled = holder_harness_router(HolderHarnessState::new());
    let request = control_request(GET_LATEST_SESSION)
        .body(Body::empty())
        .expect("request builds");
    assert_problem(
        send(&disabled, request).await,
        StatusCode::NOT_FOUND,
        pb::HolderHarnessProblemKind::NotFound,
    )
    .await;

    let composed = holder_harness_router(driven_state(AcceptFlowDriver));
    let request = Request::get(format!("{OFFER_CALLBACK}?{OFFER_FORM}"))
        .header("Idempotency-Key", IDEMPOTENCY_KEY)
        .body(Body::empty())
        .expect("request builds");
    assert_problem(
        send(&composed, request).await,
        StatusCode::UNAUTHORIZED,
        pb::HolderHarnessProblemKind::Unauthorized,
    )
    .await;
}

#[tokio::test]
async fn launches_require_one_bounded_opaque_idempotency_key() {
    let app = holder_harness_router(controlled_state());
    let long_key = "a".repeat(129);
    for values in [
        vec![],
        vec![""],
        vec!["non opaque"],
        vec![long_key.as_str()],
        vec![IDEMPOTENCY_KEY, IDEMPOTENCY_KEY],
    ] {
        let mut request = control_request(INITIATE_WALLET);
        for key in values {
            request = request.header("Idempotency-Key", key);
        }
        let response = send(
            &app,
            request
                .body(Body::from(INITIATION_PROTOBUF))
                .expect("request builds"),
        )
        .await;
        assert_problem(
            response,
            StatusCode::BAD_REQUEST,
            pb::HolderHarnessProblemKind::InvalidRequest,
        )
        .await;
    }
}
