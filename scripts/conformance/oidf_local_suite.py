#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Validate the isolated OIDF transport before handing a token to the suite runner."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit


LOOPBACK_ORIGIN = re.compile(r"https://(?:127\.0\.0\.1|\[::1\]):[0-9]{1,5}/?")
SUITE_TOKEN = re.compile(r"[A-Za-z0-9._~+/\-]+=*")


class LocalSuiteError(ValueError):
    """Stable validation error without printing endpoints or credentials."""


def validate_origin(value: str) -> None:
    if LOOPBACK_ORIGIN.fullmatch(value) is None:
        raise LocalSuiteError("local_suite_requires_https_loopback_ip")
    try:
        port = urlsplit(value).port
    except ValueError as error:
        raise LocalSuiteError("local_suite_port_invalid") from error
    if port is None or port < 1024:
        raise LocalSuiteError("local_suite_port_invalid")


def validate() -> None:
    if "CONFORMANCE_TOKEN" in os.environ:
        raise LocalSuiteError("local_mode_forbids_conformance_token")
    if "CONFORMANCE_DEV_MODE" in os.environ:
        raise LocalSuiteError("local_mode_forbids_unverified_developer_mode")
    if "DISABLE_SSL_VERIFY" in os.environ:
        raise LocalSuiteError("suite_tls_verification_required")
    for variable in ("CONFORMANCE_SERVER", "CONFORMANCE_SERVER_MTLS"):
        validate_origin(os.environ.get(variable, ""))
    ca_file = Path(os.environ.get("SSL_CERT_FILE", ""))
    if not ca_file.is_absolute() or ca_file.is_symlink() or not ca_file.is_file():
        raise LocalSuiteError("local_suite_ca_file_required")
    token = os.environ.get("OIDF_LOCAL_SUITE_TOKEN", "")
    if not 32 <= len(token) <= 4096 or SUITE_TOKEN.fullmatch(token) is None:
        raise LocalSuiteError("local_suite_token_invalid")


def main() -> int:
    try:
        validate()
    except LocalSuiteError as error:
        print(error, file=sys.stderr)
        return 64
    return 0


if __name__ == "__main__":
    sys.exit(main())
