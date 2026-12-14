// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Notification delivery and acknowledgement policy.
#![cfg(feature = "reqwest")]

use openid4vci_http::send_credential_notification;
use openid4vci_types::{NotificationEvent, NotificationRequest};
use reallyme_openid4vci_wallet::{WalletError, WalletStatus};
const fn notification_error() -> WalletError {
    WalletError::new(WalletStatus::InvalidRequest)
}

fn request(event: NotificationEvent) -> NotificationRequest {
    NotificationRequest {
        notification_id: "issuer-notification-id".to_owned(),
        event,
        event_description: Some("wallet event".to_owned()),
    }
}

#[test]
fn notification_only_succeeds_after_a_successful_http_status() {
    let request = request(NotificationEvent::CredentialAccepted);
    for status in [200, 202, 204] {
        assert_eq!(
            send_credential_notification(&request, |_| Ok(status)),
            Ok(())
        );
    }
    for status in [302, 400, 401, 500] {
        assert_eq!(
            send_credential_notification(&request, |_| Ok(status)),
            Err(notification_error())
        );
    }
    assert_eq!(
        send_credential_notification(&request, |_| Err(notification_error())),
        Err(notification_error())
    );
}

#[test]
fn notification_validation_runs_before_protected_transport() {
    let mut invalid = request(NotificationEvent::CredentialAccepted);
    invalid.notification_id.clear();
    let mut dispatched = false;
    let result = send_credential_notification(&invalid, |_| {
        dispatched = true;
        Ok(204)
    });
    assert_eq!(result, Err(notification_error()));
    assert!(!dispatched);
}

#[test]
fn every_notification_event_roundtrips_through_the_endpoint_codec() {
    for event in [
        NotificationEvent::CredentialAccepted,
        NotificationEvent::CredentialFailure,
        NotificationEvent::CredentialDeleted,
    ] {
        let request = request(event);
        let result = send_credential_notification(&request, |body| {
            let parsed = NotificationRequest::parse_json(body).map_err(|_| notification_error())?;
            assert_eq!(parsed, request);
            Ok(204)
        });
        assert_eq!(result, Ok(()));
    }
}
