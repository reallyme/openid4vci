// SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Serialized terminal outcomes for the OIDF wallet control plane.

use openid4vci_proto::generated::proto::reallyme::openid4vci::v1 as pb;

use crate::{
    HolderHarnessFlowOutcome, HolderHarnessFlowStatus, HolderHarnessProtocolRejectionReason,
};

pub(crate) fn flow_outcome_to_proto(
    outcome: HolderHarnessFlowOutcome,
) -> pb::HolderHarnessFlowOutcome {
    use pb::HolderHarnessFlowStatus as Status;
    let status = match outcome.status() {
        HolderHarnessFlowStatus::CredentialStored => Status::CredentialStored,
        HolderHarnessFlowStatus::DeferredCredentialPending => Status::DeferredCredentialPending,
        HolderHarnessFlowStatus::ProtocolRejected => Status::ProtocolRejected,
    };
    let rejection_reason = outcome.rejection_reason().map_or(
        pb::HolderHarnessRejectionReason::Unspecified,
        rejection_to_proto,
    );
    pb::HolderHarnessFlowOutcome {
        status: status.into(),
        rejection_reason: rejection_reason.into(),
    }
}

fn rejection_to_proto(
    reason: HolderHarnessProtocolRejectionReason,
) -> pb::HolderHarnessRejectionReason {
    use pb::HolderHarnessRejectionReason as Target;
    use HolderHarnessProtocolRejectionReason as Source;
    match reason {
        Source::IssuerMetadataIssuerMismatch => Target::IssuerMetadataIssuerMismatch,
        Source::AuthorizationServerIssuerMismatch => Target::AuthorizationServerIssuerMismatch,
        Source::AuthorizationIssuerMismatch => Target::AuthorizationIssuerMismatch,
        Source::AuthorizationIssuerMissing => Target::AuthorizationIssuerMissing,
        Source::AuthorizationStateMismatch => Target::AuthorizationStateMismatch,
        Source::AuthorizationStateMissing => Target::AuthorizationStateMissing,
    }
}
