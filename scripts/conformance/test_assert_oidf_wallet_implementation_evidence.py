#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Tests for composed wallet evidence binding."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from google.protobuf.message import Message
from oidf_wallet_proto import CONTRACT_VERSION, EvidenceRecord, launch_mode_number


MODULE_PATH = Path(__file__).with_name(
    "assert_oidf_wallet_implementation_evidence.py"
)
SPEC = importlib.util.spec_from_file_location(
    "assert_oidf_wallet_implementation_evidence", MODULE_PATH
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("wallet implementation evidence verifier could not be loaded")
VERIFIER = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = VERIFIER
SPEC.loader.exec_module(VERIFIER)


POSITIVE_MODULE = "oid4vci-1_0-wallet-test-credential-issuance"
REJECTION_MODULE = (
    "fapi2-security-profile-final-client-test-discovery-issuer-mismatch"
)


def suite_log(
    test_id: str, result: str, module_id: str = POSITIVE_MODULE
) -> dict[str, object]:
    return {
        "testInfo": {
            "testId": test_id,
            "testName": module_id,
            "result": result,
        }
    }


def implementation_evidence(
    test_id: str,
    module_id: str = POSITIVE_MODULE,
    flow_status: int = 1,
    flow_reason: int = 0,
) -> Message:
    return EvidenceRecord(
        schema_version=CONTRACT_VERSION,
        test_id=test_id,
        module_id=module_id,
        launch_mode=launch_mode_number("wallet_initiated"),
        flow_status=flow_status,
        flow_reason=flow_reason,
    )


class WalletImplementationEvidenceTests(unittest.TestCase):
    def test_matches_rust_binary_record(self) -> None:
        expected = b"\x08\x01\x12\x04test\x1a\x06module\x20\x01\x28\x01"
        record = implementation_evidence("test", module_id="module")
        self.assertEqual(record.SerializeToString(deterministic=True), expected)
        self.assertEqual(VERIFIER.decode_evidence(expected), record)

    def write_export(self, directory: Path, logs: dict[str, dict[str, object]]) -> None:
        directory.mkdir()
        with zipfile.ZipFile(directory / "suite.zip", "w") as bundle:
            for name, payload in logs.items():
                bundle.writestr(name, json.dumps(payload))

    def write_evidence(
        self, directory: Path, records: dict[str, Message]
    ) -> None:
        directory.mkdir()
        for test_id, payload in records.items():
            (directory / f"{test_id}.pb").write_bytes(payload.SerializeToString(deterministic=True))

    def test_accepts_bound_evidence_for_every_passing_test(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            export_dir = root / "export"
            evidence_dir = root / "evidence"
            self.write_export(
                export_dir,
                {"passed.json": suite_log("passed_test", "PASSED")},
            )
            self.write_evidence(
                evidence_dir,
                {"passed_test": implementation_evidence("passed_test")},
            )
            VERIFIER.verify_evidence(
                export_dir, evidence_dir, "wallet_initiated"
            )

            arguments = [
                str(MODULE_PATH), str(export_dir), str(evidence_dir),
                "wallet_initiated", "--expected-count",
            ]
            self.assertEqual(VERIFIER.main([*arguments, "1"]), 0)
            diagnostic = io.StringIO()
            with redirect_stderr(diagnostic):
                self.assertEqual(VERIFIER.main([*arguments, "2"]), 70)
            self.assertIn("implementation_evidence_count_mismatch", diagnostic.getvalue())
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(VERIFIER.main([*arguments[:4], "--report-count"]), 0)
            self.assertEqual(output.getvalue(), "1\n")

    def test_rejects_invalid_expected_record_counts(self) -> None:
        for value in ("", "0", "-1", "1.0", "１２", "9" * 5000):
            with self.subTest(value=value[:20]):
                with self.assertRaisesRegex(
                    VERIFIER.EvidenceError, "invalid_expected_implementation_evidence_count"
                ):
                    VERIFIER.parse_record_count(value)

    def test_rejects_missing_passing_test_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            export_dir = root / "export"
            evidence_dir = root / "evidence"
            self.write_export(
                export_dir,
                {"passed.json": suite_log("passed_test", "PASSED")},
            )
            self.write_evidence(
                evidence_dir,
                {"different_test": implementation_evidence("different_test")},
            )
            with self.assertRaisesRegex(
                VERIFIER.EvidenceError, "missing_implementation_evidence"
            ):
                VERIFIER.verify_evidence(
                    export_dir, evidence_dir, "wallet_initiated"
                )

    def test_rejects_wrong_launch_mode(self) -> None:
        record = implementation_evidence("passed_test")
        with self.assertRaisesRegex(VERIFIER.EvidenceError, "implementation_launch_mode_mismatch"):
            VERIFIER.validate_implementation_record(record, "passed_test", "issuer_initiated")

    def test_rejects_unknown_enums_unsupported_versions_and_mismatched_test_id(self) -> None:
        for field, value in (("flow_status", 98), ("flow_reason", 94), ("schema_version", 2), ("test_id", "other")):
            with self.subTest(field=field, value=value):
                record = implementation_evidence("passed_test")
                setattr(record, field, value)
                with self.assertRaisesRegex(VERIFIER.EvidenceError, "invalid_implementation_evidence"):
                    VERIFIER.validate_implementation_record(record, "passed_test", "wallet_initiated")

    def test_rejects_malformed_unknown_and_duplicate_binary_fields(self) -> None:
        body = implementation_evidence("passed_test").SerializeToString(deterministic=True)
        for invalid_body in (body[:-1] + b"\x80", body + b"\x08\x01", body + b"\x3a\x06secret"):
            with self.subTest(body=invalid_body), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "passed_test.pb").write_bytes(invalid_body)
                with self.assertRaisesRegex(VERIFIER.EvidenceError, "invalid_implementation_evidence"):
                    VERIFIER.read_implementation_evidence(root, "wallet_initiated")

    def test_rejects_legacy_json_and_oversized_evidence(self) -> None:
        for name, body, error in (
            ("passed_test.json", b"{}", "invalid_implementation_evidence_entry"),
            ("passed_test.pb", b"x" * (VERIFIER.MAX_CONTROL_MESSAGE_BYTES + 1), "invalid_implementation_evidence_size"),
        ):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / name).write_bytes(body)
                with self.assertRaisesRegex(VERIFIER.EvidenceError, error):
                    VERIFIER.read_implementation_evidence(root, "wallet_initiated")

    def test_requires_bounded_record_count(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "evidence"
            self.write_evidence(evidence, {name: implementation_evidence(name) for name in ("first", "second")})
            with mock.patch.object(VERIFIER, "MAX_IMPLEMENTATION_EVIDENCE_RECORDS", 1):
                with self.assertRaisesRegex(VERIFIER.EvidenceError, "invalid_implementation_evidence_count"):
                    VERIFIER.read_implementation_evidence(evidence, "wallet_initiated")

    def test_rejects_failed_and_skipped_suite_logs(self) -> None:
        for result in ("FAILED", "SKIPPED"):
            with self.subTest(result=result), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                export_dir = root / "export"
                evidence_dir = root / "evidence"
                self.write_export(
                    export_dir,
                    {"non_passing.json": suite_log("non_passing_test", result)},
                )
                self.write_evidence(
                    evidence_dir,
                    {
                        "non_passing_test": implementation_evidence(
                            "non_passing_test"
                        )
                    },
                )
                with self.assertRaisesRegex(
                    VERIFIER.EvidenceError, "non_passing_suite_test"
                ):
                    VERIFIER.verify_evidence(
                        export_dir, evidence_dir, "wallet_initiated"
                    )

    def test_rejects_deferred_transaction_before_credential_storage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            export_dir = root / "export"
            evidence_dir = root / "evidence"
            self.write_export(
                export_dir,
                {"passed.json": suite_log("passed_test", "PASSED")},
            )
            record = implementation_evidence("passed_test")
            record.flow_status = 2
            self.write_evidence(evidence_dir, {"passed_test": record})
            with self.assertRaisesRegex(
                VERIFIER.EvidenceError, "wallet_flow_outcome_mismatch"
            ):
                VERIFIER.verify_evidence(
                    export_dir, evidence_dir, "wallet_initiated"
                )

    def test_accepts_source_bound_protocol_rejection_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            export_dir = root / "export"
            evidence_dir = root / "evidence"
            self.write_export(
                export_dir,
                {
                    "rejected.json": suite_log(
                        "rejected_test", "PASSED", REJECTION_MODULE
                    )
                },
            )
            self.write_evidence(
                evidence_dir,
                {
                    "rejected_test": implementation_evidence(
                        "rejected_test",
                        REJECTION_MODULE,
                        3,
                        2,
                    )
                },
            )
            VERIFIER.verify_evidence(
                export_dir, evidence_dir, "wallet_initiated"
            )

    def test_rejects_evidence_bound_to_a_different_suite_module(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            export_dir = root / "export"
            evidence_dir = root / "evidence"
            self.write_export(
                export_dir,
                {
                    "rejected.json": suite_log(
                        "rejected_test", "PASSED", REJECTION_MODULE
                    )
                },
            )
            self.write_evidence(
                evidence_dir,
                {"rejected_test": implementation_evidence("rejected_test")},
            )
            with self.assertRaisesRegex(
                VERIFIER.EvidenceError, "implementation_module_mismatch"
            ):
                VERIFIER.verify_evidence(
                    export_dir, evidence_dir, "wallet_initiated"
                )


if __name__ == "__main__":
    unittest.main()
