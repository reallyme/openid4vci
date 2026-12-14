// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! ReallyMe OpenID4VCI generated protobuf message boundary.

/// Generated protobuf boundary.
pub mod generated;

#[cfg(feature = "generated")]
#[path = "generated/buffa/holder_harness_routes.rs"]
pub mod holder_harness_routes;

#[cfg(feature = "generated")]
pub mod wallet_harness;

#[cfg(feature = "generated")]
mod guard_bytes;
#[cfg(feature = "generated")]
mod guard_text;

#[cfg(feature = "generated")]
pub use guard_bytes::GuardedBytes;
#[cfg(feature = "generated")]
pub use guard_text::GuardedText;
