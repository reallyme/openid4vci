# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise the generated certification contracts at the runner boundaries."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from google.protobuf import json_format

import discover_oidf_openid4vci as discovery
from oidf_certification_proto import enum_number
from oidf_contract import (
    ISSUER,
    WALLET,
    ContractError,
    ContractErrorReason,
    ReviewedSuiteContract,
    WalletRunnerResult,
    read_module_inventory,
    read_profile_matrix,
    read_suite_contract,
    select_profile,
)

REPOSITORY = Path(__file__).resolve().parents[2]
CONTRACTS = REPOSITORY / "conformance" / "oidf"
CODEC = REPOSITORY / "scripts" / "conformance" / "oidf_contract.py"


class OidfContractTests(unittest.TestCase):
    def test_checks_reviewed_commit_and_projects_the_issuer_matrix(self) -> None:
        suite = read_suite_contract(CONTRACTS / "suite-contract.json")
        modules = read_module_inventory(CONTRACTS / "certification-module-inventory.json")
        matrix = read_profile_matrix(CONTRACTS / "profile-matrix.json")
        self.assertEqual(suite.commit, modules.suite_commit)
        self.assertEqual({plan.plan_id for plan in suite.plans if plan.certification},
                         {plan.plan_id for plan in modules.plans})

        result = subprocess.run(
            [sys.executable, str(CODEC), "issuer-matrix", str(CONTRACTS / "profile-matrix.json")],
            check=True, capture_output=True, text=True,
        )
        rows = json.loads(result.stdout)["target"]
        self.assertEqual(len(rows), 4)
        profile = rows[0]
        selected = select_profile(matrix, ISSUER, profile["plan_id"], profile["plan_expression"])
        self.assertEqual(selected.profile.profile_id, profile["profile_id"])
        self.assertEqual(selected.profile.expected_module_count, 63)
        with self.assertRaises(ContractError) as failure:
            select_profile(matrix, WALLET, profile["plan_id"], profile["plan_expression"])
        self.assertEqual(failure.exception.reason, ContractErrorReason.INVALID_PROFILE_SELECTION)

    def test_rejects_ambiguous_or_unknown_protojson_fields(self) -> None:
        candidate = ReviewedSuiteContract()
        candidate.CopyFrom(read_suite_contract(CONTRACTS / "suite-contract.json"))
        body = json_format.MessageToJson(candidate, preserving_proto_field_name=True)
        cases = {
            "duplicate": body.replace('"schema_version": 1', '"schema_version": 1, "schema_version": 2'),
            "aliased duplicate": body.replace('"schema_version": 1', '"schema_version": 1, "schemaVersion": 2'),
            "unknown nested field": body.replace('"certification": true', '"certification": true, "unreviewed": 1', 1),
            "missing certification flag": body.replace(',\n      "certification": true', "", 1),
            "invalid commit": body.replace(candidate.commit, "g" * 40),
        }
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "contract.json"
            for name, invalid in cases.items():
                with self.subTest(name=name), self.assertRaises(ContractError) as failure:
                    self.assertNotEqual(invalid, body)
                    path.write_text(invalid, encoding="utf-8")
                    read_suite_contract(path)
                self.assertEqual(failure.exception.reason, ContractErrorReason.INVALID_CONTRACT)

    def test_rejects_a_module_inventory_from_a_different_suite_commit(self) -> None:
        inventory = read_module_inventory(CONTRACTS / "certification-module-inventory.json")
        inventory.suite_commit = "d" * 40
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "inventory.json"
            path.write_text(json_format.MessageToJson(inventory), encoding="utf-8")
            result = subprocess.run(
                [
                    sys.executable, str(CODEC), "suite-commit",
                    str(CONTRACTS / "suite-contract.json"), str(path),
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 65)
            self.assertEqual(
                result.stderr.strip(), ContractErrorReason.INCONSISTENT_SUITE_COMMIT.value
            )
            self.assertEqual(result.stdout, "")

    def test_discovery_rejects_duplicate_plan_ids_and_reviewed_flag_drift(self) -> None:
        suite = read_suite_contract(CONTRACTS / "suite-contract.json")
        known = suite.plans[0]
        publisher = discovery.SourceMatch(
            "Example.java",
            f'@PublishTestPlan(testPlanName="{known.plan_id}", displayName="HAIP") '
            'public class Example { }',
        )
        with self.assertRaises(discovery.DiscoveryError):
            discovery.build_plans([publisher, publisher])

        records = [discovery.DiscoveredPlan(plan=plan) for plan in suite.plans]
        discovery.validate_contract(suite, suite.commit, records)
        records[0].plan.certification = not records[0].plan.certification
        with self.assertRaises(discovery.DiscoveryError):
            discovery.validate_contract(suite, suite.commit, records)

    def test_wallet_runner_records_failure_with_a_generated_outcome(self) -> None:
        runner = REPOSITORY / "scripts" / "conformance" / "run_oidf_oid4vci_wallet.sh"
        plan_id = "oid4vci-1_0-wallet-haip-test-plan"
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            environment = {
                **os.environ,
                "PYTHON": sys.executable,
                "OIDF_PLAN_ID": plan_id,
                "CONFORMANCE_RESULTS_DIR": temporary,
                "CONFORMANCE_SUITE_DIR": str(directory / "suite-missing"),
            }
            result = subprocess.run(
                ["sh", str(runner)], cwd=REPOSITORY, env=environment,
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stderr.strip(), "missing_conformance_suite")
            path = directory / f"{plan_id}.run.pb"
            self.assertEqual(list(directory.iterdir()), [path])
            record = WalletRunnerResult.FromString(path.read_bytes())
            self.assertEqual(record.schema_version, 1)
            self.assertEqual(record.plan_id, plan_id)
            self.assertEqual(record.outcome, enum_number(
                "OidfWalletRunnerOutcome", "OIDF_WALLET_RUNNER_OUTCOME_MISSING_CONFORMANCE_SUITE"
            ))

    def test_wallet_runner_outcomes_match_the_generated_enum(self) -> None:
        runner = REPOSITORY / "scripts" / "conformance" / "run_oidf_oid4vci_wallet.sh"
        emitted = set(re.findall(
            r'(?:fail_with_result|write_result|require_lower_hex [^\n]+) "([a-z0-9_]+)"',
            runner.read_text(encoding="utf-8"),
        ))
        enum = WalletRunnerResult.DESCRIPTOR.fields_by_name["outcome"].enum_type
        prefix = "OIDF_WALLET_RUNNER_OUTCOME_"
        self.assertEqual(emitted, {
            value.name.removeprefix(prefix).lower() for value in enum.values if value.number
        })

    def test_wallet_result_rejects_path_traversal_and_unknown_outcome(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "unused"
            for plan_id, outcome in (
                ("../outside", "missing_conformance_suite"),
                ("wallet-plan", "invented_outcome"),
                ("wallet-plan", "unspecified"),
            ):
                with self.subTest(plan_id=plan_id, outcome=outcome):
                    result = subprocess.run(
                        [sys.executable, str(CODEC), "write-wallet-result", str(directory), plan_id, outcome],
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode, 65)
                    self.assertFalse(directory.exists())


if __name__ == "__main__":
    unittest.main()
