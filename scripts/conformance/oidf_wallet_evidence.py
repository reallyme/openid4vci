#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Redacted implementation evidence for OIDF wallet module executions."""

from __future__ import annotations

import tempfile
from pathlib import Path

from google.protobuf.message import Message

from oidf_wallet_outcome_policy import OutcomePolicyError, validate_observed_outcome
from oidf_wallet_proto import (
    EVIDENCE_SUFFIX,
    MAX_CONTROL_MESSAGE_BYTES,
    TEST_ID_PATTERN,
    EvidenceRecord,
    HarnessContractError,
    build_evidence,
    flow_labels,
)


class WalletEvidenceError(Exception):
    """Stable failure raised while validating or writing redacted evidence."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def redact_launch_evidence(module_id: str, mode: str, session: Message) -> Message:
    """Bind the generated terminal outcome to the suite-module outcome policy."""
    if not session.HasField("flow"):
        raise WalletEvidenceError("invalid_harness_response")
    flow = session.flow
    try:
        status, reason = flow_labels(flow.status, flow.rejection_reason)
        validate_observed_outcome(module_id, status, reason)
        return build_evidence(module_id, mode, flow)
    except OutcomePolicyError as error:
        raise WalletEvidenceError(error.code) from error
    except HarnessContractError as error:
        raise WalletEvidenceError("invalid_harness_response") from error


def write_evidence(evidence_dir: Path, test_id: str, evidence: Message) -> None:
    """Atomically replace one bounded, redacted protobuf record."""
    if not TEST_ID_PATTERN.fullmatch(test_id):
        raise WalletEvidenceError("invalid_test_id")
    if not isinstance(evidence, EvidenceRecord):
        raise WalletEvidenceError("invalid_implementation_evidence")
    record = EvidenceRecord()
    record.CopyFrom(evidence)
    record.test_id = test_id
    if record.ByteSize() > MAX_CONTROL_MESSAGE_BYTES:
        raise WalletEvidenceError("invalid_implementation_evidence")
    temporary: Path | None = None
    try:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        destination = evidence_dir / f"{test_id}{EVIDENCE_SUFFIX}"
        with tempfile.NamedTemporaryFile(dir=evidence_dir, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(record.SerializeToString(deterministic=True))
        temporary.replace(destination)
    except OSError as error:
        raise WalletEvidenceError("evidence_write_failed") from error
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError as error:
                raise WalletEvidenceError("evidence_write_failed") from error
