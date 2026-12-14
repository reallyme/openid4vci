#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Generate exact JWT exceptions from reviewed synthetic fixture revisions."""

import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

# Pin the original blobs so a changed fixture cannot approve its own tokens.
# Retain reviewed revisions while Git history still contains their fixtures.
REVIEWED_FIXTURES = (
    (
        "crates/proto/tests/fixtures/protojson/credential-request.json",
        "39b2b6f3ec6b048f4dd76528882a762f43b3ac96",
    ),
    (
        "fuzz/corpus/credential_request_json/valid.json",
        "b7f0baace5207926956b32d18044dfa484f5e51c",
    ),
    ("vectors/openid4vci-final-negative.json", "e734061447b15478b1d7f4af2022a7a7e962a056"),
    ("vectors/openid4vci-trust-evidence.json", "84b53c1202a557d9822aaa0e965ab6b0cf04b5d5"),
)
DEFAULT_RULES = "[extend]\nuseDefault = true\n"


def stage_reviewed_fixtures(directory: Path) -> None:
    for path, revision in REVIEWED_FIXTURES:
        blob = subprocess.run(
            ["git", "--no-replace-objects", "cat-file", "blob", revision],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if blob.returncode != 0:
            # A new history can omit a reviewed fixture. It grants no exception.
            continue
        fixture = directory / path
        fixture.parent.mkdir(parents=True, exist_ok=True)
        fixture.write_bytes(blob.stdout)


def build_config(scanner: Path, temporary: Path) -> str:
    fixtures = temporary / "fixtures"
    fixtures.mkdir()
    stage_reviewed_fixtures(fixtures)
    defaults = temporary / "default.toml"
    defaults.write_text(DEFAULT_RULES, encoding="utf-8")
    # Use the scanner's own capture boundaries, including in malformed and
    # escaped test inputs. Only the pinned synthetic files are read unredacted.
    report = subprocess.run(
        [str(scanner), "dir", "--config", str(defaults), "--exit-code", "0",
         "--redact=0", "--report-format", "json", "--report-path", "-", "."],
        cwd=fixtures,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    by_path: dict[str, set[str]] = {path: set() for path, _ in REVIEWED_FIXTURES}
    for finding in json.loads(report.stdout):
        if finding["RuleID"] == "jwt":
            by_path[finding["File"]].add(finding["Secret"])

    sections = [DEFAULT_RULES.rstrip(), '[[rules]]\nid = "jwt"']
    for path, tokens in by_path.items():
        if not tokens:
            continue
        sections.append(
            '[[rules.allowlists]]\ncondition = "AND"\nregexTarget = "secret"\n'
            f"paths = {json.dumps([f'^{re.escape(path)}$'])}\n"
            f"regexes = {json.dumps([f'^{re.escape(token)}$' for token in sorted(tokens)])}"
        )
    return "\n\n".join(sections) + "\n"


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: write-gitleaks-config.py SCANNER OUTPUT", file=sys.stderr)
        return 2
    try:
        scanner = Path(sys.argv[1]).resolve()
        output = Path(sys.argv[2]).resolve()
        with TemporaryDirectory(dir=output.parent) as temporary:
            output.write_text(build_config(scanner, Path(temporary)), encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
        print("could not write the fixture exception configuration", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
