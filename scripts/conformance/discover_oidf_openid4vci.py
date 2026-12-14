#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Discover OpenID4VCI-related OIDF conformance-suite plans and modules.

The OIDF conformance suite is an external, moving project. This script inspects
the exact checked-out tree used by CI, rejects drift from the reviewed contract,
and writes machine-readable discovery artifacts. Only published plans and test
modules are evidence; incidental strings in tests, resources, or legacy aliases
must never be mistaken for executable certification coverage.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from google.protobuf.message import Message

from oidf_certification_proto import message_type
from oidf_contract import (
    ISSUER,
    WALLET,
    ContractError,
    SuiteDiscovery,
    read_suite_contract,
    write_binary_record,
)


MAX_FILE_BYTES = 1_000_000
DEFAULT_CONTRACT = Path("conformance/oidf/suite-contract.json")
DISCOVERY_FILENAME = "oidf-discovery.pb"
DiscoveredPlan = message_type("OidfDiscoveredPlan")
DiscoveredModule = message_type("OidfDiscoveredModule")
PLAN_ANNOTATION_PATTERN = re.compile(
    r"@PublishTestPlan\s*\((?P<body>.*?)\)\s*public\s+class\s+"
    r"(?P<class_name>[A-Za-z][A-Za-z0-9_]*)",
    re.DOTALL,
)
MODULE_ANNOTATION_PATTERN = re.compile(
    r"@PublishTestModule\s*\((?P<body>.*?)\)\s*public\s+class\s+"
    r"(?P<class_name>[A-Za-z][A-Za-z0-9_]*)",
    re.DOTALL,
)


@dataclass(frozen=True)
class SourceMatch:
    """One suite source file relevant to OpenID4VCI discovery."""

    path: str
    text: str


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Discover OpenID4VCI OIDF conformance-suite artifacts."
    )
    parser.add_argument("suite_dir", help="Checked-out OIDF conformance-suite directory")
    parser.add_argument(
        "output_dir",
        help="Directory that will receive the binary OpenID4VCI suite discovery record",
    )
    parser.add_argument(
        "--contract",
        default=str(DEFAULT_CONTRACT),
        help="Reviewed suite contract used to reject commit or plan inventory drift",
    )
    args = parser.parse_args()

    suite_dir = Path(args.suite_dir).resolve()
    output_dir = Path(args.output_dir).resolve()
    if not suite_dir.is_dir():
        print("suite directory does not exist", file=sys.stderr)
        return 66

    try:
        contract = read_suite_contract(Path(args.contract))
        matches = list(discover_source_matches(suite_dir))
        commit = git_output(suite_dir, "rev-parse", "HEAD")
        describe = git_output(suite_dir, "describe", "--tags", "--always")
        wallet_source = suite_dir / "src/main/java/net/openid/conformance/vci10wallet"
        if not describe or not wallet_source.is_dir():
            raise DiscoveryError("oidf_suite_source_unavailable")
        plans = build_plans(matches)
        validate_contract(contract, commit, plans)
        modules = build_modules(matches, plans)
        if {module.entity_under_test for module in modules} != {ISSUER, WALLET}:
            raise DiscoveryError("oidf_suite_module_inventory_incomplete")
        discovery = SuiteDiscovery(
            schema_version=1,
            repository=contract.repository,
            commit=commit,
            describe=describe,
            plans=plans,
            modules=modules,
        )
        output_dir.mkdir(parents=True, exist_ok=True)
        write_binary_record(output_dir / DISCOVERY_FILENAME, discovery)
    except (ContractError, DiscoveryError) as error:
        print(error, file=sys.stderr)
        return 65
    except OSError:
        print("oidf_suite_discovery_output_failed", file=sys.stderr)
        return 74
    return 0


def discover_source_matches(suite_dir: Path) -> Iterable[SourceMatch]:
    source_roots = (
        suite_dir / "src/main/java/net/openid/conformance/vci10issuer",
        suite_dir / "src/main/java/net/openid/conformance/vci10wallet",
    )
    for source_root in source_roots:
        if not source_root.is_dir():
            continue
        for path in sorted(source_root.glob("*.java")):
            text = read_text(path)
            if text is not None:
                yield SourceMatch(
                    path=path.relative_to(suite_dir).as_posix(),
                    text=text,
                )


def read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return None
    except OSError:
        return None


def build_plans(matches: list[SourceMatch]) -> list[Message]:
    discovered: dict[str, Message] = {}
    for match in matches:
        for annotation in PLAN_ANNOTATION_PATTERN.finditer(match.text):
            body = annotation.group("body")
            plan_id = string_attribute(body, "testPlanName")
            display_name = string_attribute(body, "displayName")
            if plan_id is None or display_name is None:
                raise DiscoveryError("oidf_suite_plan_annotation_invalid")
            if plan_id in discovered:
                raise DiscoveryError("oidf_suite_plan_id_duplicate")
            normalized = plan_id.lower()
            plan = DiscoveredPlan(
                display_name=display_name,
                class_name=annotation.group("class_name"),
                source=match.path,
            )
            plan.plan.plan_id = plan_id
            plan.plan.entity_under_test = infer_entity(normalized)
            plan.plan.profile = infer_profile(normalized)
            plan.plan.certification = "not part of certification program" not in display_name.lower()
            discovered[plan_id] = plan
    return [discovered[key] for key in sorted(discovered)]


def build_modules(matches: list[SourceMatch], plans: list[Message]) -> list[Message]:
    modules: list[Message] = []
    for match in matches:
        for annotation in MODULE_ANNOTATION_PATTERN.finditer(match.text):
            body = annotation.group("body")
            module_id = string_attribute(body, "testName")
            display_name = string_attribute(body, "displayName")
            if module_id is None or display_name is None:
                raise DiscoveryError("oidf_suite_module_annotation_invalid")
            entity = infer_entity(match.path.lower())
            candidate_plan_ids = [
                entry.plan.plan_id for entry in plans if entry.plan.entity_under_test == entity
            ]
            modules.append(
                DiscoveredModule(
                    module_id=module_id,
                    class_name=annotation.group("class_name"),
                    display_name=display_name,
                    candidate_plan_ids=candidate_plan_ids,
                    entity_under_test=entity,
                    topic=infer_topic((module_id + " " + display_name).lower()),
                    specification="openid4vci-1.0",
                    source=match.path,
                )
            )
    return sorted(modules, key=lambda module: (module.module_id, module.source))


def string_attribute(annotation_body: str, name: str) -> str | None:
    match = re.search(rf'\b{re.escape(name)}\s*=\s*"([^"]+)"', annotation_body)
    if match is None:
        return None
    return match.group(1)


def infer_entity(text: str) -> str:
    if "wallet" in text or "holder" in text:
        return WALLET
    if "issuer" in text or "credential_issuer" in text or "credential issuer" in text:
        return ISSUER
    return "unknown"


def infer_profile(text: str) -> str:
    if "haip" in text or "high assurance" in text:
        return "haip"
    return "base"


def infer_topic(text: str) -> str:
    if "metadata" in text:
        return "metadata"
    if "nonce" in text:
        return "nonce"
    if "dpop" in text:
        return "dpop"
    if "notification" in text:
        return "notification"
    if "deferred" in text:
        return "deferred_issuance"
    if "attestation" in text:
        return "attestation"
    if "encryption" in text or "jwe" in text:
        return "encryption"
    if "credential" in text:
        return "credential_endpoint"
    return "unspecified"


def git_output(workdir: Path, *args: str) -> str | None:
    try:
        completed = subprocess.run(
            ("git", *args),
            cwd=workdir,
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    value = completed.stdout.strip()
    if value:
        return value
    return None


def validate_contract(contract: Message, commit: str | None, plans: list[Message]) -> None:
    if contract.commit != commit:
        raise DiscoveryError("oidf_suite_commit_mismatch")
    reviewed = {plan.plan_id: plan for plan in contract.plans}
    discovered = {entry.plan.plan_id: entry.plan for entry in plans}
    if reviewed.keys() != discovered.keys():
        raise DiscoveryError("oidf_suite_plan_inventory_mismatch")
    if any(expected != discovered[plan_id] for plan_id, expected in reviewed.items()):
        raise DiscoveryError("oidf_suite_reviewed_plan_mismatch")


class DiscoveryError(ValueError):
    """Stable discovery failure without reporting untrusted suite content."""


if __name__ == "__main__":
    raise SystemExit(main())
