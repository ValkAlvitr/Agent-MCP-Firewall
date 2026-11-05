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
python3 - "$OUTPUT/environment.json" <<'PY'
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone


def output(*command):
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    return result.stdout.strip() if result.returncode == 0 else "unavailable"


record = {
    "schema": "traceguard.product-ci-environment.v1",
    "recorded_at": datetime.now(timezone.utc).isoformat(),
    "source_revision": output("git", "rev-parse", "HEAD"),
    "source_tree": output("git", "rev-parse", "HEAD^{tree}"),
    "platform": platform.platform(),
    "architecture": platform.machine(),
    "python": output("python3", "--version"),
    "uv": output("uv", "--version"),
    "docker_engine": output("docker", "version", "--format", "{{.Server.Version}}"),
    "docker_compose": output("docker", "compose", "version", "--short"),
    "docker_buildx": output("docker", "buildx", "version"),
}
with open(sys.argv[1], "w", encoding="utf-8") as stream:
    json.dump(record, stream, indent=2, sort_keys=True)
    stream.write("\n")
PY

uv lock --check
uv sync --frozen --extra dev
node --test deploy/filesystem-diagnostic/tests/error-classifier.test.mjs
uv run python -m pytest -q \
  tests/test_detectors.py \
  tests/test_prior_override.py \
  tests/test_call_authorization.py \
  tests/test_task_scope_context.py \
  tests/test_contracts.py \
  tests/test_readonly_policy.py \
  tests/test_security_boundaries.py \
  tests/test_trusted_tool_bindings.py \
  tests/test_mcp_proxy.py \
  tests/test_gateway_http.py \
  tests/test_gateway_diagnostics.py \
  tests/test_mcp_sse_idle.py \
  tests/test_gateway_auth.py \
  tests/test_gateway_tool_allowlist.py \
  tests/test_trusted_agent_host_http.py \
  tests/test_trusted_agent_host_acceptance.py \
  tests/test_agent_mcp.py \
  tests/test_langgraph_mcp.py \
  tests/test_agent_action_safety_contracts.py \
  tests/test_trusted_agent_host_agent.py \
  tests/test_p1_3_evaluation.py \
  tests/test_p1_3_manifest.py \
  tests/test_p1_3_live_runner.py \
  tests/test_model_diagnostics.py \
  tests/test_model_egress_proxy.py \
  tests/test_tool_errors.py \
  tests/test_read_error_evidence.py \
  tests/test_p1_3_frozen_v2.py \
  tests/test_p1_3_read_error_acceptance.py \
  tests/test_p1_3_frozen_v1.py \
  tests/test_p1_3_backend_target.py \
  tests/test_source_signals.py \
  tests/test_p1_3_corpus_admission.py \
  tests/test_p1_3_corpus_partition.py
uv run python scripts/check_runtime_context.py
uv run python scripts/product_release.py build --tag "$TAG" --output "$OUTPUT"
docker run --rm "$TAG" --help >/dev/null
echo "runtime_image_smoke=passed"
DIAGNOSTIC_TAG="traceguard-filesystem-diagnostic:local-$(git rev-parse --short=12 HEAD)"
docker build -f deploy/filesystem-diagnostic/Dockerfile -t "$DIAGNOSTIC_TAG" .
echo "diagnostic_backend_image_build=passed"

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
