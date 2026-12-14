#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Read reviewed OIDF inputs and serialize runner-owned evidence."""

from __future__ import annotations

import argparse
import json
import re
import sys
from enum import Enum
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit

from google.protobuf import json_format
from google.protobuf.descriptor import Descriptor
from google.protobuf.message import Message

from oidf_certification_proto import enum_number, message_type

MAX_CONTRACT_BYTES = 1_048_576
MAX_PROTOJSON_DEPTH = 16
MAX_VARIANT_VALUE_LENGTH = 128
EXPECTED_ISSUER_PROFILES = 4
ISSUER = "credential_issuer"
WALLET = "wallet"
ROLES = frozenset((ISSUER, WALLET))
PLAN_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
PROFILE_ID = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
PLAN_SELECTION = re.compile(r"\[([A-Za-z0-9_]{1,128})=([A-Za-z0-9_.-]{1,128})\]")
COMMIT = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
SUITE_REPOSITORY = "https://gitlab.com/openid/conformance-suite"

ReviewedSuiteContract = message_type("OidfReviewedSuiteContract")
ProfileMatrix = message_type("OidfCertificationProfileMatrix")
ProfileSelection = message_type("OidfCertificationProfileSelection")
ModuleInventory = message_type("OidfCertificationModuleInventory")
PlanVariantDefaults = message_type("OidfPlanVariantDefaults")
SuiteDiscovery = message_type("OidfSuiteDiscovery")
WalletRunnerResult = message_type("OidfWalletRunnerResult")


class ContractErrorReason(str, Enum):
    INVALID_CONTRACT = "invalid_oidf_contract"
    INVALID_PROFILE_SELECTION = "invalid_oidf_profile_selection"
    INCONSISTENT_SUITE_COMMIT = "inconsistent_oidf_suite_commit"
    INVALID_WALLET_OUTCOME = "invalid_oidf_wallet_outcome"


class ContractError(Exception):
    def __init__(self, reason: ContractErrorReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


def unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ContractError(ContractErrorReason.INVALID_CONTRACT)
    return fields


def check_field_aliases(value: object, descriptor: Descriptor, depth: int = 0) -> None:
    if not isinstance(value, dict) or depth >= MAX_PROTOJSON_DEPTH:
        raise ContractError(ContractErrorReason.INVALID_CONTRACT)
    fields = {field.json_name: field for field in descriptor.fields}
    fields.update(descriptor.fields_by_name)
    seen: set[int] = set()
    for name, child in value.items():
        field = fields.get(name)
        if field is None or field.number in seen:
            raise ContractError(ContractErrorReason.INVALID_CONTRACT)
        seen.add(field.number)
        if field.message_type is not None and child is not None:
            children = child if isinstance(child, list) else [child]
            for member in children:
                check_field_aliases(member, field.message_type, depth + 1)


def read_protojson(path: Path, message: Message) -> Message:
    try:
        with path.open("rb") as source:
            body = source.read(MAX_CONTRACT_BYTES + 1)
        if not body or len(body) > MAX_CONTRACT_BYTES:
            raise ContractError(ContractErrorReason.INVALID_CONTRACT)
        value = json.loads(body.decode("utf-8"), object_pairs_hook=unique_json_object)
        # The protobuf runtime accepts both field spellings. Reject occurrences
        # of both spellings for one field before decoding the generated type.
        check_field_aliases(value, message.DESCRIPTOR)
        return json_format.ParseDict(
            value, message, max_recursion_depth=MAX_PROTOJSON_DEPTH
        )
    except (OSError, ValueError, json_format.ParseError, RecursionError) as error:
        raise ContractError(ContractErrorReason.INVALID_CONTRACT) from error


def read_suite_contract(path: Path) -> Message:
    suite = read_protojson(path, ReviewedSuiteContract())
    plan_ids = {plan.plan_id for plan in suite.plans}
    if (
        suite.schema_version != 1
        or suite.repository != SUITE_REPOSITORY
        or COMMIT.fullmatch(suite.commit) is None
        or not suite.describe
        or not plan_ids
        or len(plan_ids) != len(suite.plans)
        or any(
            PLAN_ID.fullmatch(plan.plan_id) is None
            or plan.entity_under_test not in ROLES
            or plan.profile not in {"base", "haip"}
            or not plan.HasField("certification")
            for plan in suite.plans
        )
    ):
        raise ContractError(ContractErrorReason.INVALID_CONTRACT)
    return suite


def read_module_inventory(path: Path) -> Message:
    inventory = read_protojson(path, ModuleInventory())
    plan_ids = {plan.plan_id for plan in inventory.plans}
    if (
        inventory.schema_version != 1
        or COMMIT.fullmatch(inventory.suite_commit) is None
        or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", inventory.suite_version) is None
        or not plan_ids
        or len(plan_ids) != len(inventory.plans)
        or any(PLAN_ID.fullmatch(plan_id) is None for plan_id in plan_ids)
    ):
        raise ContractError(ContractErrorReason.INVALID_CONTRACT)
    for plan in inventory.plans:
        variant_keys = set(plan.plan_variant_keys)
        defaults = plan.default_plan_variant.ListFields()
        if (
            not plan.HasField("default_plan_variant")
            or SHA256.fullmatch(plan.module_variant_sha256) is None
            or not plan.module_ids
            or len(set(plan.module_ids)) != len(plan.module_ids)
            or any(PLAN_ID.fullmatch(module_id) is None for module_id in plan.module_ids)
            or not variant_keys
            or len(variant_keys) != len(plan.plan_variant_keys)
            or not variant_keys.issubset(PlanVariantDefaults.DESCRIPTOR.fields_by_name)
            or any(
                field.name not in variant_keys
                or not value
                or len(value) > MAX_VARIANT_VALUE_LENGTH
                for field, value in defaults
            )
        ):
            raise ContractError(ContractErrorReason.INVALID_CONTRACT)
    return inventory


def source_repository_valid(value: str) -> bool:
    if any(character.isspace() or not character.isprintable() for character in value):
        return False
    try:
        url = urlsplit(value)
        port = url.port
    except ValueError:
        return False
    return (
        url.scheme == "https"
        and bool(url.hostname)
        and (port is None or port > 0)
        and url.username is None
        and url.password is None
        and "?" not in value
        and "#" not in value
    )


def parse_plan_expression(expression: str) -> tuple[str, dict[str, str]]:
    plan_id, separator, _ = expression.partition("[")
    if PLAN_ID.fullmatch(plan_id) is None or not separator:
        raise ContractError(ContractErrorReason.INVALID_PROFILE_SELECTION)
    selections: dict[str, str] = {}
    position = len(plan_id)
    while position < len(expression):
        selection = PLAN_SELECTION.match(expression, position)
        if selection is None or selection[1] in selections:
            raise ContractError(ContractErrorReason.INVALID_PROFILE_SELECTION)
        selections[selection[1]] = selection[2]
        position = selection.end()
    return plan_id, selections


def read_profile_matrix(path: Path) -> Message:
    matrix = read_protojson(path, ProfileMatrix())
    ids = {profile.profile_id for profile in matrix.profiles}
    selections = {
        (profile.entity_under_test, profile.plan_id, profile.plan_expression)
        for profile in matrix.profiles
    }
    if (
        matrix.schema_version != 2
        or not source_repository_valid(matrix.source_repository)
        or not ids
        or len(ids) != len(matrix.profiles)
        or len(selections) != len(matrix.profiles)
    ):
        raise ContractError(ContractErrorReason.INVALID_CONTRACT)
    for profile in matrix.profiles:
        expression_plan_id, _ = parse_plan_expression(profile.plan_expression)
        if (
            PROFILE_ID.fullmatch(profile.profile_id) is None
            or profile.entity_under_test not in ROLES
            or len(profile.profile_id) > 128
            or expression_plan_id != profile.plan_id
            or not profile.expected_module_count
        ):
            raise ContractError(ContractErrorReason.INVALID_CONTRACT)
    return matrix


def select_profile(matrix: Message, role: str, plan_id: str, expression: str) -> Message:
    for profile in matrix.profiles:
        if (
            profile.entity_under_test == role
            and profile.plan_id == plan_id
            and profile.plan_expression == expression
        ):
            return ProfileSelection(
                profile=profile, source_repository=matrix.source_repository
            )
    raise ContractError(ContractErrorReason.INVALID_PROFILE_SELECTION)


def write_binary_record(path: Path, message: Message) -> None:
    temporary: Path | None = None
    try:
        with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(message.SerializeToString(deterministic=True))
        temporary.replace(path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def write_wallet_result(directory: Path, plan_id: str, reason: str) -> None:
    if PLAN_ID.fullmatch(plan_id) is None or re.fullmatch(r"[a-z0-9_]+", reason) is None:
        raise ContractError(ContractErrorReason.INVALID_WALLET_OUTCOME)
    try:
        outcome = enum_number(
            "OidfWalletRunnerOutcome", "OIDF_WALLET_RUNNER_OUTCOME_" + reason.upper()
        )
    except KeyError as error:
        raise ContractError(ContractErrorReason.INVALID_WALLET_OUTCOME) from error
    if outcome == 0:
        raise ContractError(ContractErrorReason.INVALID_WALLET_OUTCOME)
    directory.mkdir(parents=True, exist_ok=True)
    record = WalletRunnerResult(schema_version=1, plan_id=plan_id, outcome=outcome)
    write_binary_record(directory / f"{plan_id}.run.pb", record)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)

    suite = commands.add_parser("suite-commit")
    suite.add_argument("contract", type=Path)
    suite.add_argument("inventory", type=Path)

    profile = commands.add_parser("select-profile")
    profile.add_argument("matrix", type=Path)
    profile.add_argument("role", choices=sorted(ROLES))
    profile.add_argument("plan_id")
    profile.add_argument("expression")

    issuer = commands.add_parser("issuer-matrix")
    issuer.add_argument("matrix", type=Path)

    result = commands.add_parser("write-wallet-result")
    result.add_argument("directory", type=Path)
    result.add_argument("plan_id")
    result.add_argument("outcome")

    args = parser.parse_args()
    try:
        if args.operation == "suite-commit":
            contract = read_suite_contract(args.contract)
            inventory = read_module_inventory(args.inventory)
            if contract.commit != inventory.suite_commit:
                raise ContractError(ContractErrorReason.INCONSISTENT_SUITE_COMMIT)
            print(contract.commit)
        elif args.operation == "select-profile":
            selected = select_profile(
                read_profile_matrix(args.matrix), args.role, args.plan_id, args.expression
            )
            print(json_format.MessageToJson(selected, preserving_proto_field_name=True))
        elif args.operation == "issuer-matrix":
            matrix = read_profile_matrix(args.matrix)
            profiles = [profile for profile in matrix.profiles if profile.entity_under_test == ISSUER]
            if len(profiles) != EXPECTED_ISSUER_PROFILES:
                raise ContractError(ContractErrorReason.INVALID_CONTRACT)
            # GitHub Actions requires a JSON matrix with a target dimension.
            print(json.dumps(
                {
                    "target": [
                        json_format.MessageToDict(profile, preserving_proto_field_name=True)
                        for profile in profiles
                    ],
                },
                separators=(",", ":"),
            ))
        else:
            write_wallet_result(args.directory, args.plan_id, args.outcome)
    except ContractError as error:
        print(error.reason.value, file=sys.stderr)
        return 65
    except OSError:
        print("oidf_contract_output_failed", file=sys.stderr)
        return 74
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
