#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Load the canonical holder-harness contract into the Python protobuf runtime."""

from __future__ import annotations

import base64
import re
import sys
from pathlib import Path

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from google.protobuf.message import DecodeError, Message


APPLICATION_PROTOBUF = "application/protobuf"
MAX_CONTROL_MESSAGE_BYTES = 65_536
PACKAGE = "reallyme.openid4vci.v1."
EVIDENCE_SUFFIX = ".pb"
TEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_DESCRIPTOR = Path(__file__).with_name("generated_contracts") / "holder-harness.b64"
_FILES = descriptor_pb2.FileDescriptorSet.FromString(
    base64.b64decode(b"".join(_DESCRIPTOR.read_bytes().splitlines()), validate=True)
)
_POOL = descriptor_pool.DescriptorPool()
for _file in _FILES.file:
    _POOL.Add(_file)
CONTRACT_VERSION = _POOL.FindEnumTypeByName(
    PACKAGE + "HolderHarnessContractVersion"
).values_by_name["HOLDER_HARNESS_CONTRACT_VERSION_V1"].number


class HarnessContractError(Exception):
    """A control-plane body does not satisfy the schema or its required invariants."""


def _message(name: str) -> type[Message]:
    return message_factory.GetMessageClass(_POOL.FindMessageTypeByName(PACKAGE + name))


def _parse(name: str, body: bytes) -> Message:
    if len(body) > MAX_CONTROL_MESSAGE_BYTES:
        raise HarnessContractError("invalid_harness_response")
    try:
        message = _message(name).FromString(body)
    except DecodeError as error:
        raise HarnessContractError("invalid_harness_response") from error
    # The adapter sends deterministic messages. Refuse unknown fields and
    # repeated or conflicting wire members before interpreting any outcome.
    message.DiscardUnknownFields()
    if message.SerializeToString(deterministic=True) != body:
        raise HarnessContractError("invalid_harness_response")
    return message


def _enum_member(type_name: str, number: int, prefix: str) -> str:
    values = _POOL.FindEnumTypeByName(PACKAGE + type_name).values_by_number
    member = values.get(number)
    if member is None or not member.name.startswith(prefix):
        raise HarnessContractError("invalid_harness_response")
    return member.name.removeprefix(prefix).lower()


_SERVICE = _POOL.FindServiceByName(PACKAGE + "OpenId4VciHolderHarnessService")
EvidenceRecord = _message("HolderHarnessEvidenceRecord")


def harness_rpc_path(method: str) -> str:
    return f"/{_SERVICE.full_name}/{_SERVICE.methods_by_name[method].name}"


def _enum_number(type_name: str, value: str, prefix: str) -> int:
    member = _POOL.FindEnumTypeByName(PACKAGE + type_name).values_by_name.get(
        prefix + value.upper()
    )
    if member is None or member.number == 0 or value != member.name.removeprefix(prefix).lower():
        raise HarnessContractError("invalid_implementation_evidence")
    return member.number


def launch_mode_number(mode: str) -> int:
    return _enum_number("HolderHarnessLaunchMode", mode, "HOLDER_HARNESS_LAUNCH_MODE_")


def flow_labels(status: int, reason: int) -> tuple[str, str | None]:
    label = _enum_member("HolderHarnessFlowStatus", status, "HOLDER_HARNESS_FLOW_STATUS_")
    rejection = _enum_member(
        "HolderHarnessRejectionReason", reason, "HOLDER_HARNESS_REJECTION_REASON_"
    )
    return label, None if reason == 0 else rejection


def build_evidence(module_id: str, mode: str, flow: Message) -> Message:
    return EvidenceRecord(
        schema_version=CONTRACT_VERSION,
        module_id=module_id,
        launch_mode=launch_mode_number(mode),
        flow_status=flow.status,
        flow_reason=flow.rejection_reason,
    )


def decode_evidence(body: bytes) -> Message:
    return _parse("HolderHarnessEvidenceRecord", body)


def _encode_request(method: str, **values: str) -> bytes:
    name = _SERVICE.methods_by_name[method].input_type.name
    try:
        request = _message(name)(**values)
    except (TypeError, UnicodeError, ValueError) as error:
        raise HarnessContractError("invalid_harness_request") from error
    if request.ByteSize() > MAX_CONTROL_MESSAGE_BYTES:
        raise HarnessContractError("invalid_harness_request")
    return request.SerializeToString(deterministic=True)


def encode_wallet_initiation(issuer: str, configuration_id: str) -> bytes:
    return _encode_request(
        "InitiateWallet", credential_issuer=issuer, credential_configuration_id=configuration_id
    )


def decode_offer_session(method: str, body: bytes) -> Message:
    response = _parse(_SERVICE.methods_by_name[method].output_type.name, body)
    if not response.HasField("session"):
        raise HarnessContractError("invalid_harness_response")
    session = response.session
    if not session.HasField("session_id") or session.WhichOneof("offer") is None:
        raise HarnessContractError("invalid_harness_response")
    return session


def decode_flow_failure(body: bytes) -> str:
    problem = _parse("HolderHarnessProblem", body)
    if problem.WhichOneof("failure") != "flow":
        raise HarnessContractError("invalid_harness_response")
    name = _enum_member("OpenId4VciErrorReason", problem.flow, "OPEN_ID4_VCI_ERROR_REASON_HTTP_")
    return name.removeprefix("wallet_flow_")


def composed_flow_enabled(body: bytes) -> bool:
    health = _parse("GetHealthResponse", body)
    return health.contract_version == CONTRACT_VERSION and health.composed_flow_driver_enabled


if __name__ == "__main__":
    try:
        enabled = composed_flow_enabled(sys.stdin.buffer.read(MAX_CONTROL_MESSAGE_BYTES + 1))
    except HarnessContractError:
        enabled = False
    raise SystemExit(0 if enabled else 1)
