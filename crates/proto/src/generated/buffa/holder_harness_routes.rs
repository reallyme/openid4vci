// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! HTTP operation paths generated from the holder harness service descriptor.

/// HTTP POST path for the protobuf LaunchOffer operation.
pub const LAUNCH_OFFER: &str = "/reallyme.openid4vci.v1.OpenId4VciHolderHarnessService/LaunchOffer";

/// HTTP POST path for the protobuf InitiateWallet operation.
pub const INITIATE_WALLET: &str =
    "/reallyme.openid4vci.v1.OpenId4VciHolderHarnessService/InitiateWallet";

/// HTTP POST path for the protobuf GetLatestSession operation.
pub const GET_LATEST_SESSION: &str =
    "/reallyme.openid4vci.v1.OpenId4VciHolderHarnessService/GetLatestSession";

/// HTTP POST path for the protobuf ResetSessions operation.
pub const RESET_SESSIONS: &str =
    "/reallyme.openid4vci.v1.OpenId4VciHolderHarnessService/ResetSessions";

/// HTTP POST path for the protobuf GetHealth operation.
pub const GET_HEALTH: &str = "/reallyme.openid4vci.v1.OpenId4VciHolderHarnessService/GetHealth";
