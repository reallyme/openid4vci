#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Canonicalize projected TLC observations and compare the Rust fixtures."""

import argparse
import json
from itertools import groupby
from pathlib import Path


OBSERVATION = ("scenario", "step", "now", "operation", "input", "decision")
TOKEN_FAMILY = OBSERVATION + (
    "first_code", "second_code", "first_access", "first_refresh", "first_refreshed_access",
    "second_refreshed_access", "second_access", "second_refresh", "access_entries", "refresh_entries",
)
TEXT_FIELDS = {"scenario", "operation", "input", "decision", "first_code", "second_code"}
FIELDS = {
    "OAuthRedemptionReplay": OBSERVATION
    + ("par_used", "code_created", "code_available", "par_expiry", "code_deadline", "token_issued"),
    "DeferredIssuanceReplay": OBSERVATION + ("expiry", "ready", "consumed"),
    "OAuthCodePublicationDeadlineReplay": TOKEN_FAMILY,
    "OAuthCodeRetentionReplay": TOKEN_FAMILY,
    "OAuthReplayRevocationReplay": TOKEN_FAMILY,
}


def read_rows(path, fields):
    rows = []
    field_types = tuple(str if field in TEXT_FIELDS else int for field in fields)
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        # PrintT emits a TLA+ tuple whose members use JSON string and integer syntax.
        if not line.startswith('<<"REPLAY", ') or not line.endswith(">>"):
            raise ValueError(f"{path.name}:{number} has an invalid observation")
        row = json.loads("[" + line[2:-2] + "]")[1:]
        if len(row) != len(fields):
            raise ValueError(f"{path.name}:{number} has an invalid field count")
        if any(type(value) is not expected for value, expected in zip(row, field_types)):
            raise ValueError(f"{path.name}:{number} has an invalid field type")
        rows.append(dict(zip(fields, row)))
    if not rows:
        raise ValueError(f"{path.name} contains no observations")
    rows.sort(key=lambda row: (row["scenario"], row["step"]))
    for scenario, members in groupby(rows, key=lambda row: row["scenario"]):
        trace = list(members)
        steps = {row["step"] for row in trace}
        finals = [row for row in trace if row["operation"] == "final"]
        if len(steps) != len(trace) or len(trace) < 2 or finals != [trace[-1]]:
            raise ValueError(f"{path.name} has an incomplete or duplicate trace for {scenario}")
    return rows


def check_traces(output_dir, fixture_dir, update):
    produced = {path.stem for path in output_dir.glob("*.rows")}
    if produced != FIELDS.keys():
        raise ValueError("TLC must produce each configured replay fixture")
    for model, fields in FIELDS.items():
        rows = read_rows(output_dir / f"{model}.rows", fields)
        encoded = "[\n  " + ",\n  ".join(json.dumps(row) for row in rows) + "\n]\n"
        fixture = fixture_dir / f"{model}.json"
        if update:
            fixture.write_text(encoded, encoding="utf-8")
        elif fixture.read_text(encoding="utf-8") != encoded:
            raise ValueError(f"{fixture.name} differs from TLC output. Run with --update-traces.")
        print(f"{model}: {len(rows)} replay observations")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("fixture_dir", type=Path)
    parser.add_argument("--update-traces", action="store_true")
    args = parser.parse_args()
    try:
        check_traces(args.output_dir, args.fixture_dir, args.update_traces)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Formal trace check failed: {error}\n")


if __name__ == "__main__":
    main()
