#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUTPUT=""
WITH_INTEGRATION=0

while (($#)); do
  case "$1" in
    --output)
      [[ $# -ge 2 ]] || { echo "--output requires a directory" >&2; exit 2; }
      OUTPUT="$2"
      shift 2
      ;;
    --with-integration)
      WITH_INTEGRATION=1
      shift
      ;;
    *)
      echo "unknown option: $1" >&2
      exit 2
      ;;
  esac
done

[[ -n "$OUTPUT" ]] || { echo "--output is required" >&2; exit 2; }
if ! git status --porcelain=v1 | awk '
  $1 == "??" && $2 ~ /^reports\/product-release-[^/]+\/$/ { next }
  { dirty = 1 }
  END { exit dirty }
'; then
  echo "product_ci requires a clean source worktree; only reports/product-release-* evidence directories are allowed" >&2
  exit 2
fi
if ((WITH_INTEGRATION)); then
  [[ -n "${TRACEGUARD_TEST_POSTGRES_DSN:-}" ]] || { echo "TRACEGUARD_TEST_POSTGRES_DSN is required for integration checks" >&2; exit 2; }
  [[ -n "${TRACEGUARD_QDRANT_URL:-}" ]] || { echo "TRACEGUARD_QDRANT_URL is required for integration checks" >&2; exit 2; }
fi

mkdir -p "$OUTPUT"
OUTPUT="$(cd "$OUTPUT" && pwd)"
exec > >(tee -a "$OUTPUT/product-ci.log") 2>&1
cd "$ROOT"

TAG="traceguard:local-$(git rev-parse --short=12 HEAD)"
echo "source_revision=$(git rev-parse HEAD)"
echo "source_tree=$(git rev-parse HEAD^{tree})"

uv lock --check
uv sync --frozen --extra dev
uv run python -m pytest -q \
  tests/test_call_authorization.py \
  tests/test_task_scope_context.py \
  tests/test_contracts.py \
  tests/test_readonly_policy.py \
  tests/test_security_boundaries.py \
  tests/test_trusted_tool_bindings.py \
  tests/test_mcp_proxy.py \
  tests/test_gateway_http.py
uv run python scripts/check_runtime_context.py
uv run python scripts/product_release.py build --tag "$TAG" --output "$OUTPUT"
docker run --rm "$TAG" --help >/dev/null
echo "runtime_image_smoke=passed"

if ((WITH_INTEGRATION)); then
  uv run python -m pytest -q \
    tests/test_audit_pool_integration.py::AuditPoolIntegrationTests \
    tests/test_postgres_batch_integration.py::PostgresBatchIntegrationTests \
    tests/test_postgres_store_integration.py::PostgresStoreIntegrationTests \
    tests/test_store_backends.py::PostgresStoreContractTests \
    tests/test_remote_qdrant_contract.py::RemoteQdrantContractTests
  echo "optional_integration=passed"
else
  echo "optional_integration=not_run"
fi

echo "product_ci=passed"
