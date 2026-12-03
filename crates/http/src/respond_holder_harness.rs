// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bounded HTTP responses for the holder conformance harness.

use axum::body::Bytes;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as pb;
use openid4vci_proto_codec::{encode_proto, OpenId4VciProtoJson};

use crate::map_http_error_reason::holder_harness_flow_error_reason_to_proto;
use crate::HolderHarnessFlowErrorReason;

pub(crate) const APPLICATION_PROTOBUF: &str = "application/protobuf";

#[derive(Clone, Copy)]
pub(crate) enum Problem {
    InvalidRequest,
    UnsupportedMediaType,
    NotFound,
    PayloadTooLarge,
    Unauthorized,
    ServiceUnavailable,
    ServerError,
    WalletFlowFailed(HolderHarnessFlowErrorReason),
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let (status, failure) = problem_to_proto(self);
        let mut response = protobuf_response(
            status,
            &pb::HolderHarnessProblem {
                failure: Some(failure),
            },
        );
        if response.status() == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

pub(crate) fn reply<M: OpenId4VciProtoJson>(result: Result<M, Problem>) -> Response {
    match result {
        Ok(message) => protobuf_response(StatusCode::OK, &message),
        Err(problem) => problem.into_response(),
    }
}

fn problem_to_proto(problem: Problem) -> (StatusCode, pb::holder_harness_problem::Failure) {
    use pb::{holder_harness_problem::Failure, HolderHarnessProblemKind as Kind};
    let (status, kind) = match problem {
        Problem::InvalidRequest => (StatusCode::BAD_REQUEST, Kind::InvalidRequest),
        Problem::UnsupportedMediaType => (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Kind::UnsupportedMediaType,
        ),
        Problem::NotFound => (StatusCode::NOT_FOUND, Kind::NotFound),
        Problem::PayloadTooLarge => (StatusCode::PAYLOAD_TOO_LARGE, Kind::PayloadTooLarge),
        Problem::Unauthorized => (StatusCode::UNAUTHORIZED, Kind::Unauthorized),
        Problem::ServiceUnavailable => (StatusCode::SERVICE_UNAVAILABLE, Kind::ServiceUnavailable),
        Problem::ServerError => (StatusCode::INTERNAL_SERVER_ERROR, Kind::ServerError),
        Problem::WalletFlowFailed(reason) => {
            return (
                StatusCode::BAD_GATEWAY,
                Failure::Flow(holder_harness_flow_error_reason_to_proto(reason).into()),
            );
        }
    };
    (status, Failure::Control(kind.into()))
}

fn protobuf_response<M: OpenId4VciProtoJson>(status: StatusCode, message: &M) -> Response {
    let headers = [
        (CONTENT_TYPE, HeaderValue::from_static(APPLICATION_PROTOBUF)),
        (CACHE_CONTROL, HeaderValue::from_static("no-store")),
    ];
    match encode_proto(message) {
        Ok(body) => (status, headers, Bytes::from_owner(body)).into_response(),
        Err(_) => {
            // An encoding failure must never publish a partial success body.
            // Both error fields are fixed, so this fallback fits the codec limit.
            let problem = pb::HolderHarnessProblem {
                failure: Some(pb::holder_harness_problem::Failure::Control(
                    pb::HolderHarnessProblemKind::ServerError.into(),
                )),
            };
            let body = encode_proto(&problem).map_or_else(|_| Bytes::new(), Bytes::from_owner);
            (StatusCode::INTERNAL_SERVER_ERROR, headers, body).into_response()
        }
    }
}
