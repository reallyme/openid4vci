// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Rust entry points for the Wallet conformance harness.

#[cfg(feature = "axum-holder-harness")]
pub use crate::axum_holder_harness::{
    holder_harness_max_body_bytes as wallet_harness_max_body_bytes,
    holder_harness_router as wallet_harness_router,
    HolderHarnessControlError as WalletHarnessControlError,
    HolderHarnessError as WalletHarnessError, HolderHarnessState as WalletHarnessState,
};

pub use crate::drive_holder_harness_flow::{
    HolderHarnessFlowDriver as WalletHarnessFlowDriver,
    HolderHarnessFlowError as WalletHarnessFlowError,
    HolderHarnessFlowErrorReason as WalletHarnessFlowErrorReason,
    HolderHarnessFlowOutcome as WalletHarnessFlowOutcome,
    HolderHarnessFlowRequest as WalletHarnessFlowRequest,
    HolderHarnessFlowStatus as WalletHarnessFlowStatus,
    HolderHarnessProtocolRejectionReason as WalletHarnessProtocolRejectionReason,
};
