// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Protobuf types and routes for the Wallet conformance harness.
//!
//! These re-exports share the message descriptors and routes of the existing
//! Wallet test control plane.

pub use crate::generated::proto::reallyme::openid4vci::v1::{
    GetHealthRequest, GetHealthResponse, GetLatestSessionRequest, GetLatestSessionResponse,
    HolderHarnessContractVersion as WalletHarnessContractVersion,
    HolderHarnessEvidenceRecord as WalletHarnessEvidenceRecord,
    HolderHarnessFlowOutcome as WalletHarnessFlowOutcome,
    HolderHarnessFlowStatus as WalletHarnessFlowStatus,
    HolderHarnessInlineOfferSummary as WalletHarnessInlineOfferSummary,
    HolderHarnessLaunchMode as WalletHarnessLaunchMode,
    HolderHarnessOfferSession as WalletHarnessOfferSession,
    HolderHarnessProblem as WalletHarnessProblem,
    HolderHarnessProblemKind as WalletHarnessProblemKind,
    HolderHarnessReferencedOfferSummary as WalletHarnessReferencedOfferSummary,
    HolderHarnessRejectionReason as WalletHarnessRejectionReason, InitiateWalletRequest,
    InitiateWalletResponse, LaunchOfferRequest, LaunchOfferResponse, ResetSessionsRequest,
    ResetSessionsResponse,
};
pub use crate::holder_harness_routes as routes;
