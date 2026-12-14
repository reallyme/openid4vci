// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wallet delivery boundary for OpenID4VCI notifications.

use openid4vci_types::NotificationRequest;
use reallyme_openid4vci_wallet::{WalletError, WalletResult, WalletStatus};
use zeroize::Zeroizing;

/// Validates and sends a typed Notification Request to its authenticated endpoint.
///
/// The callback posts the body using `application/json` with the access token
/// from the issuance and any required proof. The wallet may acknowledge
/// delivery in its outbox only after a successful response.
pub fn send_credential_notification(
    request: &NotificationRequest,
    post_json: impl FnOnce(&Zeroizing<String>) -> WalletResult<u16>,
) -> WalletResult<()> {
    let body = Zeroizing::new(request.to_json().map_err(|_| notification_error())?);
    let status = post_json(&body)?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(notification_error())
    }
}

const fn notification_error() -> WalletError {
    WalletError::new(WalletStatus::InvalidRequest)
}
