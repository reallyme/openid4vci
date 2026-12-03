#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Bind passing OIDF wallet logs to redacted composed-implementation evidence."""

from __future__ import annotations

import json
import os
import stat
import sys
import zipfile
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from typing import Any

from google.protobuf.message import Message

from oidf_wallet_outcome_policy import (
    OutcomePolicyError,
    expected_outcome,
    validate_observed_outcome,
)
from oidf_wallet_proto import (
    CONTRACT_VERSION,
    EVIDENCE_SUFFIX,
    MAX_CONTROL_MESSAGE_BYTES,
    TEST_ID_PATTERN,
    HarnessContractError,
    decode_evidence,
    flow_labels,
    launch_mode_number,
)


MAX_ARCHIVES = 8
MAX_LOGS_PER_ARCHIVE = 2048
MAX_IMPLEMENTATION_EVIDENCE_RECORDS = MAX_ARCHIVES * MAX_LOGS_PER_ARCHIVE
MAX_LOG_BYTES = 16 * 1024 * 1024
ALLOWED_LAUNCH_MODES = {"wallet_initiated", "issuer_initiated"}


@dataclass(frozen=True)
class ExportedResult:
    module_id: str
    result: str


class EvidenceError(Exception):
    """Privacy-safe evidence validation failure."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def main(arguments: list[str]) -> int:
    options = arguments[4:]
    has_expected_count = len(options) == 2 and options[0] == "--expected-count"
    report_count = options == ["--report-count"]
    if len(arguments) < 4 or (options and not (has_expected_count or report_count)):
        sys.stderr.write(
            "usage: assert_oidf_wallet_implementation_evidence.py "
            "<suite-export-dir> <implementation-evidence-dir> <launch-mode> "
            "[--report-count | --expected-count <count>]\n"
        )
        return 64
    try:
        expected_count = parse_record_count(options[1]) if has_expected_count else None
        actual_count = verify_evidence(
            Path(arguments[1]), Path(arguments[2]), arguments[3], expected_count
        )
    except EvidenceError as error:
        sys.stderr.write(f"OIDF wallet implementation evidence failed: {error.code}\n")
        return 70
    if report_count:
        print(actual_count)
    return 0


def parse_record_count(value: str) -> int:
    if (
        len(value) > len(str(MAX_IMPLEMENTATION_EVIDENCE_RECORDS))
        or not value.isascii()
        or not value.isdecimal()
    ):
        raise EvidenceError("invalid_expected_implementation_evidence_count")
    count = int(value)
    if not 1 <= count <= MAX_IMPLEMENTATION_EVIDENCE_RECORDS:
        raise EvidenceError("invalid_expected_implementation_evidence_count")
    return count


def verify_evidence(
    export_dir: Path,
    evidence_dir: Path,
    launch_mode: str,
    expected_count: int | None = None,
) -> int:
    if launch_mode not in ALLOWED_LAUNCH_MODES:
        raise EvidenceError("invalid_launch_mode")
    exported_results = read_exported_results(export_dir)
    passed_ids = {
        test_id
        for test_id, exported in exported_results.items()
        if exported.result == "PASSED"
    }
    if not passed_ids:
        raise EvidenceError("missing_passing_suite_tests")
    evidence = read_implementation_evidence(evidence_dir, launch_mode)
    if expected_count is not None and len(evidence) != expected_count:
        raise EvidenceError("implementation_evidence_count_mismatch")
    evidence_ids = set(evidence)
    if not passed_ids.issubset(evidence_ids):
        raise EvidenceError("missing_implementation_evidence")
    if not evidence_ids.issubset(set(exported_results)):
        raise EvidenceError("unbound_implementation_evidence")
    for test_id in passed_ids:
        if evidence[test_id].module_id != exported_results[test_id].module_id:
            raise EvidenceError("implementation_module_mismatch")
    return len(evidence)


def read_exported_results(export_dir: Path) -> dict[str, ExportedResult]:
    if not export_dir.is_dir():
        raise EvidenceError("missing_suite_export_dir")
    archives = sorted(export_dir.glob("*.zip"))
    if not archives or len(archives) > MAX_ARCHIVES:
        raise EvidenceError("invalid_suite_export_count")
    results: dict[str, ExportedResult] = {}
    for archive in archives:
        read_export_archive(archive, results)
    if not results:
        raise EvidenceError("missing_suite_test_logs")
    return results


def read_export_archive(
    archive: Path, results: dict[str, ExportedResult]
) -> None:
    try:
        with zipfile.ZipFile(archive) as bundle:
            log_entries = [
                entry
                for entry in bundle.infolist()
                if not entry.is_dir() and entry.filename.endswith(".json")
            ]
            if not log_entries or len(log_entries) > MAX_LOGS_PER_ARCHIVE:
                raise EvidenceError("invalid_suite_log_count")
            for entry in log_entries:
                if entry.file_size <= 0 or entry.file_size > MAX_LOG_BYTES:
                    raise EvidenceError("invalid_suite_log_size")
                payload = decode_json(bundle.read(entry))
                record_exported_result(payload, results)
    except (OSError, zipfile.BadZipFile, RuntimeError) as error:
        raise EvidenceError("invalid_suite_export") from error


def record_exported_result(
    payload: Any, results: dict[str, ExportedResult]
) -> None:
    if not isinstance(payload, dict) or not isinstance(payload.get("testInfo"), dict):
        raise EvidenceError("invalid_suite_test_log")
    test_info = payload["testInfo"]
    test_id = test_info.get("testId")
    module_id = test_info.get("testName")
    result = test_info.get("result")
    if not isinstance(test_id, str) or TEST_ID_PATTERN.fullmatch(test_id) is None:
        raise EvidenceError("invalid_suite_test_id")
    if result != "PASSED":
        raise EvidenceError("non_passing_suite_test")
    if not isinstance(module_id, str):
        raise EvidenceError("invalid_suite_module_id")
    try:
        expected_outcome(module_id)
    except OutcomePolicyError as error:
        raise EvidenceError(error.code) from error
    existing = results.get(test_id)
    exported = ExportedResult(module_id=module_id, result=result)
    if existing is not None and existing != exported:
        raise EvidenceError("conflicting_suite_test_result")
    results[test_id] = exported


def read_implementation_evidence(
    evidence_dir: Path, launch_mode: str
) -> dict[str, Message]:
    if not evidence_dir.is_dir():
        raise EvidenceError("missing_implementation_evidence_dir")
    records: dict[str, Message] = {}
    try:
        with os.scandir(evidence_dir) as directory:
            entries = sorted(
                item.name for item in islice(directory, MAX_IMPLEMENTATION_EVIDENCE_RECORDS + 1)
            )
    except OSError as error:
        raise EvidenceError("implementation_evidence_read_failed") from error
    if not entries:
        raise EvidenceError("missing_implementation_evidence")
    if len(entries) > MAX_IMPLEMENTATION_EVIDENCE_RECORDS:
        raise EvidenceError("invalid_implementation_evidence_count")
    for name in entries:
        entry = evidence_dir / name
        if entry.suffix != EVIDENCE_SUFFIX:
            raise EvidenceError("invalid_implementation_evidence_entry")
        test_id = entry.stem
        if TEST_ID_PATTERN.fullmatch(test_id) is None:
            raise EvidenceError("invalid_implementation_test_id")
        try:
            descriptor = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(descriptor, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise EvidenceError("invalid_implementation_evidence_entry")
                body = stream.read(MAX_CONTROL_MESSAGE_BYTES + 1)
        except OSError as error:
            raise EvidenceError("implementation_evidence_read_failed") from error
        if not body or len(body) > MAX_CONTROL_MESSAGE_BYTES:
            raise EvidenceError("invalid_implementation_evidence_size")
        try:
            record = decode_evidence(body)
        except HarnessContractError as error:
            raise EvidenceError("invalid_implementation_evidence") from error
        validate_implementation_record(record, test_id, launch_mode)
        records[test_id] = record
    return records


def validate_implementation_record(record: Message, test_id: str, launch_mode: str) -> None:
    if record.schema_version != CONTRACT_VERSION or record.test_id != test_id:
        raise EvidenceError("invalid_implementation_evidence")
    try:
        if record.launch_mode != launch_mode_number(launch_mode):
            raise EvidenceError("implementation_launch_mode_mismatch")
        status, reason = flow_labels(record.flow_status, record.flow_reason)
        validate_observed_outcome(record.module_id, status, reason)
    except HarnessContractError as error:
        raise EvidenceError("invalid_implementation_evidence") from error
    except OutcomePolicyError as error:
        raise EvidenceError(error.code) from error


def decode_json(body: bytes) -> Any:
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise EvidenceError("invalid_json") from error


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
