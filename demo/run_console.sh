#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

host="${TRACEGUARD_CONSOLE_HOST:-127.0.0.1}"
port="${TRACEGUARD_CONSOLE_PORT:-8765}"
db="${TRACEGUARD_CONSOLE_DB:-reports/manual-demo/console.db}"

if [[ "$host" != "127.0.0.1" && "$host" != "localhost" && "$host" != "::1" ]]; then
  echo "Refusing non-loopback bind for this local demo: $host" >&2
  exit 2
fi

mkdir -p "$(dirname "$db")"
read -r -p "First admin username [demo-admin]: " username
username="${username:-demo-admin}"
read -r -s -p "First admin password (at least 12 characters): " password
printf '\n'
if (( ${#password} < 12 )); then
  echo "Password must contain at least 12 characters." >&2
  exit 2
fi
read -r -s -p "Confirm password: " password_confirmation
printf '\n'
if [[ "$password" != "$password_confirmation" ]]; then
  echo "Passwords do not match." >&2
  exit 2
fi
export TRACEGUARD_AUTH_BOOTSTRAP_USERNAME="$username"
export TRACEGUARD_AUTH_BOOTSTRAP_PASSWORD="$password"
unset password password_confirmation

echo "Starting local TraceGuard Console at http://${host}:${port}"
echo "SQLite audit database: ${db}"
echo "Use the first-admin credentials you just entered to sign in."
echo "Stop with Ctrl-C. This service is bound to loopback only."
exec python -m traceguard.cli console --host "$host" --port "$port" --audit-db "$db"
