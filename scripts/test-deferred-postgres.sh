#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
# SPDX-License-Identifier: MIT OR Apache-2.0

set -euo pipefail
umask 077

cd "$(cd "$(dirname "$0")/.." && pwd)"
cargo test --locked -p openid4vci-deferred-postgres --test restart_claims --no-run

pg_bin="${1:-$(pg_config --bindir)}"
# A short path avoids the Unix-domain socket length limit on macOS.
scratch="$(mktemp -d /tmp/vci-db.XXXXXXXX)"
export DEFERRED_TEST_PG_CTL="$pg_bin/pg_ctl"
export DEFERRED_TEST_PG_DATA="$scratch/data"
export DEFERRED_TEST_PG_LOG="$scratch/postgres.log"

cleanup() {
  "$DEFERRED_TEST_PG_CTL" -D "$DEFERRED_TEST_PG_DATA" -m immediate -w stop >/dev/null 2>&1 || true
  rm -rf -- "$scratch"
}
trap cleanup EXIT

"$pg_bin/initdb" -D "$DEFERRED_TEST_PG_DATA" --username=deferred_test \
  --auth-local=trust --auth-host=reject --encoding=UTF8 --no-locale >/dev/null
touch "$DEFERRED_TEST_PG_DATA/.deferred-integration-database"
cat >>"$DEFERRED_TEST_PG_DATA/postgresql.conf" <<CONFIG
listen_addresses = ''
unix_socket_directories = '$scratch'
unix_socket_permissions = 0700
fsync = on
synchronous_commit = on
CONFIG
"$DEFERRED_TEST_PG_CTL" -D "$DEFERRED_TEST_PG_DATA" -l "$DEFERRED_TEST_PG_LOG" -w start

export DEFERRED_TEST_DB_POSTGRES_URI="host=$scratch user=deferred_test dbname=postgres"
export DEFERRED_TEST_DB_POSTGRES_TLS_MODE=allow-plaintext-development
export DEFERRED_TEST_DB_POSTGRES_MAX_POOL_SIZE=2
export DEFERRED_TEST_DB_POSTGRES_LOCK_TIMEOUT_MILLIS=5000
cargo test --locked -p openid4vci-deferred-postgres --test restart_claims -- --ignored
