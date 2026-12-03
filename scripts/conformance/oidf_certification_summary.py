#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Write and verify the versioned OpenID4VCI certification summary."""

from __future__ import annotations

import argparse
import base64
import os
import re
import stat
import sys
from enum import Enum
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import NoReturn
from urllib.parse import urlsplit

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from google.protobuf.message import DecodeError, Message


SUMMARY_FILENAME = "summary.pb"
WALLET_EVIDENCE_DIRECTORY = "wallet-implementation-evidence"
MAX_SUMMARY_BYTES = 65_536
MAX_TEXT_BYTES = 4_096
MAX_UINT32 = (1 << 32) - 1
GIT_SHA1_BYTES = 20
SHA256_BYTES = 32
PACKAGE = "reallyme.openid4vci.v1."

_DESCRIPTOR = Path(__file__).with_name("generated_contracts") / "oidf-certification.b64"
_POOL = descriptor_pool.DescriptorPool()
_FILES = descriptor_pb2.FileDescriptorSet.FromString(
    base64.b64decode(b"".join(_DESCRIPTOR.read_bytes().splitlines()), validate=True)
)
for _file in _FILES.file:
    _POOL.Add(_file)


def _enum_number(enum: str, member: str) -> int:
    return _POOL.FindEnumTypeByName(PACKAGE + enum).values_by_name[member].number


CertificationSummary = message_factory.GetMessageClass(
    _POOL.FindMessageTypeByName(PACKAGE + "OidfCertificationSummary")
)
SUMMARY_VERSION = _enum_number(
    "OidfCertificationSummaryVersion", "OIDF_CERTIFICATION_SUMMARY_VERSION_V1"
)
PASSED = _enum_number("OidfCertificationResult", "OIDF_CERTIFICATION_RESULT_PASSED")


class SummaryErrorReason(str, Enum):
    INVALID_ARGUMENTS = "invalid_summary_arguments"
    INVALID_SUMMARY = "invalid_certification_summary"
    PROFILE_MISMATCH = "certification_summary_profile_mismatch"
    READ_FAILED = "certification_summary_read_failed"
    WRITE_FAILED = "certification_summary_write_failed"


class SummaryError(Exception):
    def __init__(self, reason: SummaryErrorReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


def _text(value: str) -> bool:
    return (
        bool(value)
        and len(value.encode("utf-8")) <= MAX_TEXT_BYTES
        and all(character.isprintable() for character in value)
    )


def _url(value: str, *, require_https: bool = False) -> bool:
    if not _text(value) or any(character.isspace() for character in value):
        return False
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        return False
    return (
        (parsed.scheme == "https" or (not require_https and parsed.scheme == "http"))
        and bool(parsed.hostname)
        and (port is None or port > 0)
        and parsed.username is None
        and parsed.password is None
        and "?" not in value
        and "#" not in value
    )


def _source_valid(source: Message) -> bool:
    return (
        _url(source.repository, require_https=True)
        and len(source.commit_sha1) == GIT_SHA1_BYTES
        and source.worktree_clean
    )


def validate_summary(summary: Message) -> None:
    role = summary.WhichOneof("implementation")
    if (
        summary.schema_version != SUMMARY_VERSION
        or summary.result != PASSED
        or not _source_valid(summary.adapter_source)
        or re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", summary.profile_id) is None
        or not all(_text(value) for value in (
            summary.profile_id, summary.plan_id, summary.plan_expression, summary.oidf_alias
        ))
        or len(summary.suite_commit_sha1) != GIT_SHA1_BYTES
        or len(summary.suite_export_sha256) != SHA256_BYTES
        or role is None
    ):
        raise SummaryError(SummaryErrorReason.INVALID_SUMMARY)
    implementation = getattr(summary, role)
    if (
        re.fullmatch(r"[A-Za-z0-9_-]{1,128}\.redacted\.json", implementation.redacted_config)
        is None
        or len(implementation.binary_sha256) != SHA256_BYTES
    ):
        raise SummaryError(SummaryErrorReason.INVALID_SUMMARY)
    if role == "issuer":
        valid = _url(implementation.base_url)
    else:
        valid = (
            _url(implementation.harness_endpoint)
            and _url(implementation.harness_health_endpoint)
            and _source_valid(implementation.implementation_source)
            and implementation.evidence_count > 0
            and implementation.evidence_directory == WALLET_EVIDENCE_DIRECTORY
        )
    if not valid:
        raise SummaryError(SummaryErrorReason.INVALID_SUMMARY)


def _file_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev, metadata.st_ino, metadata.st_size,
        metadata.st_mtime_ns, metadata.st_ctime_ns,
    )


def read_summary(directory: Path) -> Message:
    path = directory / SUMMARY_FILENAME
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or not 1 <= before.st_size <= MAX_SUMMARY_BYTES:
            raise SummaryError(SummaryErrorReason.INVALID_SUMMARY)
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode) or _file_identity(opened) != _file_identity(before):
                raise SummaryError(SummaryErrorReason.INVALID_SUMMARY)
            body = stream.read(MAX_SUMMARY_BYTES + 1)
            after = os.fstat(stream.fileno())
        if (
            len(body) != before.st_size
            or _file_identity(before) != _file_identity(after)
            or _file_identity(before) != _file_identity(path.lstat())
        ):
            raise SummaryError(SummaryErrorReason.INVALID_SUMMARY)
    except OSError as error:
        raise SummaryError(SummaryErrorReason.READ_FAILED) from error
    try:
        summary = CertificationSummary.FromString(body)
    except DecodeError as error:
        raise SummaryError(SummaryErrorReason.INVALID_SUMMARY) from error
    # A deterministic round trip detects duplicate or conflicting fields and
    # excludes unrecognized extensions from the evidence.
    summary.DiscardUnknownFields()
    if summary.SerializeToString(deterministic=True) != body:
        raise SummaryError(SummaryErrorReason.INVALID_SUMMARY)
    validate_summary(summary)
    return summary


def write_summary(directory: Path, summary: Message) -> None:
    validate_summary(summary)
    body = summary.SerializeToString(deterministic=True)
    if len(body) > MAX_SUMMARY_BYTES:
        raise SummaryError(SummaryErrorReason.INVALID_SUMMARY)
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(dir=directory, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(body)
        temporary.replace(directory / SUMMARY_FILENAME)
        temporary = None
    except OSError as error:
        raise SummaryError(SummaryErrorReason.WRITE_FAILED) from error
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError as error:
                raise SummaryError(SummaryErrorReason.WRITE_FAILED) from error


def assert_profile(summary: Message, role: str, profile_id: str, suite_commit: str) -> None:
    if (
        summary.WhichOneof("implementation") != role
        or summary.profile_id != profile_id
        or summary.suite_commit_sha1.hex() != suite_commit
    ):
        raise SummaryError(SummaryErrorReason.PROFILE_MISMATCH)


def _digest(value: str, size: int) -> bytes:
    if len(value) != size * 2 or re.fullmatch(r"[0-9a-f]+", value) is None:
        raise SummaryError(SummaryErrorReason.INVALID_ARGUMENTS)
    return bytes.fromhex(value)


def _evidence_count(value: str) -> int:
    if re.fullmatch(r"[1-9][0-9]{0,9}", value) is None or int(value) > MAX_UINT32:
        raise SummaryError(SummaryErrorReason.INVALID_ARGUMENTS)
    return int(value)


def _summary_from_arguments(arguments: argparse.Namespace) -> Message:
    summary = CertificationSummary(
        schema_version=SUMMARY_VERSION,
        result=PASSED,
        profile_id=arguments.profile_id,
        plan_id=arguments.plan_id,
        plan_expression=arguments.plan_expression,
        oidf_alias=arguments.oidf_alias,
        suite_commit_sha1=_digest(arguments.suite_commit, GIT_SHA1_BYTES),
        suite_export_sha256=_digest(arguments.suite_export_sha256, SHA256_BYTES),
    )
    summary.adapter_source.repository = arguments.source_repository
    summary.adapter_source.commit_sha1 = _digest(arguments.source_commit, GIT_SHA1_BYTES)
    # Both runners independently check this invariant immediately before writing.
    summary.adapter_source.worktree_clean = True
    binary = _digest(arguments.binary_sha256, SHA256_BYTES)
    if arguments.command == "write-issuer":
        summary.issuer.base_url = arguments.base_url
        summary.issuer.redacted_config = arguments.redacted_config
        summary.issuer.binary_sha256 = binary
    else:
        wallet = summary.wallet
        wallet.harness_endpoint = arguments.harness_endpoint
        wallet.harness_health_endpoint = arguments.harness_health_endpoint
        wallet.redacted_config = arguments.redacted_config
        wallet.implementation_source.repository = arguments.implementation_repository
        wallet.implementation_source.commit_sha1 = _digest(arguments.implementation_commit, GIT_SHA1_BYTES)
        wallet.implementation_source.worktree_clean = True
        wallet.binary_sha256 = binary
        wallet.evidence_count = _evidence_count(arguments.evidence_count)
        wallet.evidence_directory = WALLET_EVIDENCE_DIRECTORY
    return summary


class _SummaryArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise SummaryError(SummaryErrorReason.INVALID_ARGUMENTS)


def _argument_parser() -> argparse.ArgumentParser:
    parser = _SummaryArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    write_issuer = commands.add_parser("write-issuer")
    write_wallet = commands.add_parser("write-wallet")
    for writer in (write_issuer, write_wallet):
        writer.add_argument("--directory", type=Path, required=True)
        for field in (
            "source-repository", "source-commit", "profile-id", "plan-id", "plan-expression",
            "oidf-alias", "suite-commit", "suite-export-sha256", "redacted-config", "binary-sha256",
        ):
            writer.add_argument(f"--{field}", required=True)
    write_issuer.add_argument("--base-url", required=True)
    for field in (
        "harness-endpoint", "harness-health-endpoint", "implementation-repository",
        "implementation-commit", "evidence-count",
    ):
        write_wallet.add_argument(f"--{field}", required=True)
    check = commands.add_parser("check")
    check.add_argument("--directory", type=Path, required=True)
    check.add_argument("--role", choices=("issuer", "wallet"), required=True)
    check.add_argument("--profile-id", required=True)
    check.add_argument("--suite-commit", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        arguments = _argument_parser().parse_args(argv)
        if arguments.command == "check":
            summary = read_summary(arguments.directory)
            assert_profile(summary, arguments.role, arguments.profile_id, arguments.suite_commit)
        else:
            write_summary(arguments.directory, _summary_from_arguments(arguments))
    except (SummaryError, UnicodeError) as error:
        reason = error.reason if isinstance(error, SummaryError) else SummaryErrorReason.INVALID_ARGUMENTS
        print(f"OIDF certification summary failed: {reason.value}", file=sys.stderr)
        return 70
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
