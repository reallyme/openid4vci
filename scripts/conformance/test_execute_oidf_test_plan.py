#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Tests for authenticated local and hosted OIDF plan execution modes."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


REPOSITORY = Path(__file__).resolve().parents[2]
WRAPPER = REPOSITORY / "scripts/conformance/execute_oidf_test_plan.sh"


class ExecuteOidfTestPlanTests(unittest.TestCase):
    def run_wrapper(
        self, mode: str | None, extra_environment: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as directory:
            temporary = Path(directory)
            runner = temporary / "runner.py"
            runner.write_text(
                "import json, os, sys\n"
                "print(json.dumps({'dev': os.getenv('CONFORMANCE_DEV_MODE'), "
                "'token': os.getenv('CONFORMANCE_TOKEN'), 'args': sys.argv[1:]}))\n",
                encoding="utf-8",
            )
            config = temporary / "config.json"
            config.write_text("{}\n", encoding="utf-8")
            ca_file = temporary / "loopback-ca.pem"
            ca_file.write_bytes(b"mock runner does not open the trust anchor")
            environment = {
                "PATH": os.environ.get("PATH", os.defpath),
                "PYTHON": os.environ.get("PYTHON", sys.executable),
                "SSL_CERT_FILE": str(ca_file),
            }
            if mode == "local":
                environment.update({
                    "CONFORMANCE_SERVER": "https://127.0.0.1:8743/",
                    "CONFORMANCE_SERVER_MTLS": "https://[::1]:8744/",
                    "OIDF_LOCAL_SUITE_TOKEN": "local-suite-token-with-at-least-32-bytes",
                })
            if mode is not None:
                environment["OIDF_CONFORMANCE_MODE"] = mode
            if extra_environment is not None:
                environment.update(extra_environment)
            return subprocess.run(
                [
                    str(WRAPPER),
                    str(runner),
                    str(temporary / "export"),
                    "test-plan[variant=value]",
                    str(config),
                ],
                cwd=REPOSITORY,
                env=environment,
                check=False,
                capture_output=True,
                text=True,
            )

    def test_local_mode_uses_a_scoped_token_without_disabling_tls(self) -> None:
        result = self.run_wrapper("local")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertIsNone(payload["dev"])
        self.assertEqual(payload["token"], "local-suite-token-with-at-least-32-bytes")

    def test_accepts_padded_bearer_token_from_the_upstream_suite(self) -> None:
        token = "a" * 84 + "+/=="
        result = self.run_wrapper("local", {"OIDF_LOCAL_SUITE_TOKEN": token})
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["token"], token)

    def test_hosted_mode_preserves_token_without_developer_mode(self) -> None:
        result = self.run_wrapper(
            "hosted",
            {
                "CONFORMANCE_TOKEN": "test-token",
                "CONFORMANCE_SERVER": "https://certification.example/",
                "CONFORMANCE_SERVER_MTLS": "https://mtls.certification.example/",
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertIsNone(payload["dev"])
        self.assertEqual(payload["token"], "test-token")

    def test_ambiguous_or_unsafe_modes_fail_closed(self) -> None:
        cases = {
            "missing_mode": (None, {}, "mode_must_be_local_or_hosted"),
            "local_with_token": (
                "local",
                {"CONFORMANCE_TOKEN": "test-token"},
                "local_mode_forbids_conformance_token",
            ),
            "local_developer_mode": (
                "local",
                {"CONFORMANCE_DEV_MODE": ""},
                "local_mode_forbids_unverified_developer_mode",
            ),
            "local_invalid_token": (
                "local",
                {"OIDF_LOCAL_SUITE_TOKEN": "short"},
                "local_suite_token_invalid",
            ),
            "local_missing_ca": (
                "local",
                {"SSL_CERT_FILE": ""},
                "local_suite_ca_file_required",
            ),
            "local_invalid_port": (
                "local",
                {"CONFORMANCE_SERVER_MTLS": "https://127.0.0.1:65536/"},
                "local_suite_port_invalid",
            ),
            "local_non_loopback": (
                "local",
                {"CONFORMANCE_SERVER": "https://certification.example:8743/"},
                "local_suite_requires_https_loopback_ip",
            ),
            "local_origin_with_credentials": (
                "local",
                {"CONFORMANCE_SERVER": "https://127.0.0.1:8743@external.example:8743/"},
                "local_suite_requires_https_loopback_ip",
            ),
            "local_plain_http": (
                "local",
                {"CONFORMANCE_SERVER": "http://127.0.0.1:8743/"},
                "local_suite_requires_https_loopback_ip",
            ),
            "tls_disabling_flag": (
                "local",
                {"DISABLE_SSL_VERIFY": ""},
                "suite_tls_verification_required",
            ),
            "hosted_without_token": (
                "hosted",
                {
                    "CONFORMANCE_SERVER": "https://certification.example/",
                    "CONFORMANCE_SERVER_MTLS": "https://mtls.certification.example/",
                },
                "hosted_mode_requires_conformance_token",
            ),
            "hosted_developer_mode": (
                "hosted",
                {
                    "CONFORMANCE_DEV_MODE": "1",
                    "CONFORMANCE_TOKEN": "test-token",
                    "CONFORMANCE_SERVER": "https://certification.example/",
                    "CONFORMANCE_SERVER_MTLS": "https://mtls.certification.example/",
                },
                "hosted_mode_forbids_developer_mode",
            ),
            "hosted_local_server": (
                "hosted",
                {
                    "CONFORMANCE_TOKEN": "test-token",
                    "CONFORMANCE_SERVER": "https://localhost:8443/",
                    "CONFORMANCE_SERVER_MTLS": "https://localhost:8444/",
                },
                "hosted_mode_requires_public_server",
            ),
        }
        for name, (mode, environment, error_code) in cases.items():
            with self.subTest(name=name):
                result = self.run_wrapper(mode, environment)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error_code, result.stderr)


if __name__ == "__main__":
    unittest.main()
