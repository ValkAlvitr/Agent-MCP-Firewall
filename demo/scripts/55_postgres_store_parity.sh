#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
compose_file="$root/demo/docker-compose.postgres-test.yml"
report="$root/reports/postgres-store-parity.json"
project="traceguard-postgres-test-$$"
tmpdir=$(mktemp -d)
password_file="$tmpdir/postgres-password"
printf 'traceguard-test-%s\n' "$$" > "$password_file"
export POSTGRES_PASSWORD="$(<"$password_file")"
cleanup() {
  docker compose -p "$project" -f "$compose_file" down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$tmpdir"
}
trap cleanup EXIT

docker compose -p "$project" -f "$compose_file" up -d --wait postgres-test >/dev/null
docker compose -p "$project" -f "$compose_file" exec -T postgres-test pg_isready -U traceguard -d traceguard_test >/dev/null
dsn="postgresql://traceguard:${POSTGRES_PASSWORD}@127.0.0.1:55432/traceguard_test"
export TRACEGUARD_TEST_POSTGRES_DSN="$dsn"
python3 -m unittest tests.test_store_backends.SQLiteStoreContractTests tests.test_store_backends.PostgresStoreContractTests >/dev/null

python3 - "$report" <<'PY'
import json
import sys
from pathlib import Path
from traceguard.postgres_schema import MIGRATIONS

Path(sys.argv[1]).write_text(json.dumps({
    "schema_version": "postgres_store_parity.v1",
    "status": "passed",
    "sqlite_contract": "passed",
    "postgres_contract": "passed",
    "migration_count": len(MIGRATIONS),
    "credential_values_recorded": False,
}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
cat "$report"
