#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Certification summary wire and runner command coverage."""

from __future__ import annotations

import io
from contextlib import redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import oidf_certification_summary as summary


SOURCE_COMMIT = "12" * 20
WALLET_COMMIT = "34" * 20
SUITE_COMMIT = "56" * 20
BINARY_DIGEST = "ab" * 32
EXPORT_DIGEST = "cd" * 32


def write_arguments(directory: Path, role: str) -> list[str]:
    common = [
        f"write-{role}", "--directory", str(directory),
        "--source-repository", "https://github.com/reallyme/openid4vci",
        "--source-commit", SOURCE_COMMIT, "--profile-id", f"{role}-haip",
        "--plan-id", f"oid4vci-{role}-test", "--plan-expression", f"oid4vci-{role}-test[format=mdoc]",
        "--oidf-alias", "synthetic-suite-alias", "--suite-commit", SUITE_COMMIT,
        "--suite-export-sha256", EXPORT_DIGEST, "--binary-sha256", BINARY_DIGEST,
        "--redacted-config", f"oid4vci-{role}-config.redacted.json",
    ]
    if role == "issuer":
        return [*common, "--base-url", "https://issuer.example/"]
    return [
        *common, "--harness-endpoint", "https://wallet.example/oidf/vci",
        "--harness-health-endpoint", "https://wallet.example/healthz",
        "--implementation-repository", "https://github.com/example/wallet-implementation",
        "--implementation-commit", WALLET_COMMIT, "--evidence-count", "8",
    ]


class CertificationSummaryTests(unittest.TestCase):
    def test_runner_commands_and_gate_share_the_generated_record(self) -> None:
        for role in ("issuer", "wallet"):
            with self.subTest(role=role), TemporaryDirectory() as temporary:
                directory = Path(temporary)
                self.assertEqual(summary.main(write_arguments(directory, role)), 0)
                self.assertEqual([path.name for path in directory.iterdir()], ["summary.pb"])
                record = summary.read_summary(directory)
                self.assertEqual(record.WhichOneof("implementation"), role)
                self.assertEqual(record.adapter_source.commit_sha1.hex(), SOURCE_COMMIT)
                self.assertTrue(record.adapter_source.worktree_clean)
                self.assertEqual(record.suite_export_sha256.hex(), EXPORT_DIGEST)
                self.assertEqual(getattr(record, role).binary_sha256.hex(), BINARY_DIGEST)
                if role == "wallet":
                    self.assertEqual(record.wallet.implementation_source.commit_sha1.hex(), WALLET_COMMIT)
                    self.assertEqual(record.wallet.evidence_count, 8)
                check = [
                    "check", "--directory", str(directory), "--role", role,
                    "--profile-id", f"{role}-haip", "--suite-commit", SUITE_COMMIT,
                ]
                self.assertEqual(summary.main(check), 0)
                wrong_role = "wallet" if role == "issuer" else "issuer"
                for option, value in (
                    ("--role", wrong_role), ("--profile-id", "other"), ("--suite-commit", "00" * 20),
                ):
                    invalid = check.copy()
                    invalid[invalid.index(option) + 1] = value
                    with redirect_stderr(io.StringIO()) as diagnostic:
                        self.assertEqual(summary.main(invalid), 70)
                    self.assertIn("certification_summary_profile_mismatch", diagnostic.getvalue())

    def test_rejects_noncanonical_malformed_or_oversized_protobuf(self) -> None:
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.assertEqual(summary.main(write_arguments(directory, "issuer")), 0)
            path = directory / summary.SUMMARY_FILENAME
            valid = path.read_bytes()
            for body in (
                b"", b"{\"schema_version\":3}", valid[:-1],
                valid + b"\x08\x01", valid + b"\x60\x01",
                b"x" * (summary.MAX_SUMMARY_BYTES + 1),
            ):
                path.write_bytes(body)
                with self.assertRaisesRegex(summary.SummaryError, "invalid_certification_summary"):
                    summary.read_summary(directory)
            # Supplying both role members must fail even when the last one is valid.
            self.assertEqual(summary.main(write_arguments(directory, "wallet")), 0)
            wallet_only = summary.CertificationSummary(
                wallet=summary.read_summary(directory).wallet,
            ).SerializeToString(deterministic=True)
            path.write_bytes(valid + wallet_only)
            with self.assertRaisesRegex(summary.SummaryError, "invalid_certification_summary"):
                summary.read_summary(directory)

    def test_rejects_invalid_record_values_and_symlinks(self) -> None:
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            self.assertEqual(summary.main(write_arguments(directory, "wallet")), 0)
            path = directory / summary.SUMMARY_FILENAME
            original = path.read_bytes()
            mutations = (
                lambda record: setattr(record, "schema_version", 2),
                lambda record: setattr(record, "result", 0),
                lambda record: setattr(record.wallet, "evidence_count", 0),
                lambda record: setattr(record.wallet, "evidence_directory", "../other"),
                lambda record: setattr(record.wallet, "redacted_config", "/tmp/config.redacted.json"),
                lambda record: setattr(record.wallet.implementation_source, "worktree_clean", False),
                lambda record: setattr(record.wallet, "harness_endpoint", "https://user:password@example.com"),
                lambda record: setattr(record, "suite_export_sha256", b"short"),
            )
            for mutate in mutations:
                record = summary.CertificationSummary.FromString(original)
                mutate(record)
                path.write_bytes(record.SerializeToString(deterministic=True))
                with self.assertRaisesRegex(summary.SummaryError, "invalid_certification_summary"):
                    summary.read_summary(directory)
            path.unlink()
            target = directory / "other.pb"
            target.write_bytes(original)
            path.symlink_to(target)
            with self.assertRaisesRegex(summary.SummaryError, "invalid_certification_summary"):
                summary.read_summary(directory)

    def test_failed_writer_does_not_publish_or_log_arguments(self) -> None:
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            arguments = write_arguments(directory, "issuer")
            arguments[arguments.index("--binary-sha256") + 1] = "sensitive-invalid-value"
            with redirect_stderr(io.StringIO()) as diagnostic:
                self.assertEqual(summary.main(arguments), 70)
            self.assertIn("invalid_summary_arguments", diagnostic.getvalue())
            self.assertNotIn("sensitive-invalid-value", diagnostic.getvalue())
            self.assertEqual(list(directory.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
