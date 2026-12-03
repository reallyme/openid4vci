#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
#
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail
: "${TLA_TOOLS_JAR:?The pinned TLA+ Tools JAR path is required.}"
bash scripts/check-formal-models.sh "$TLA_TOOLS_JAR"
