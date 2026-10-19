#!/usr/bin/env bash
set -euo pipefail

ARCHIVE="${TRACEGUARD_ARCHIVE_PATH:-dist/traceguard-mcp-submission.tar.gz}"
AUDIT="${TRACEGUARD_AUDIT_PATH:-dist/traceguard-mcp-submission-audit.json}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1704067200}"

mkdir -p "$(dirname "${ARCHIVE}")" "$(dirname "${AUDIT}")"

required_files=(
  reports/gateway-multirow-insert-20260920.md
  reports/gateway-insert-baseline-1-20260920.json
  reports/gateway-insert-baseline-2-20260920.json
  reports/gateway-insert-candidate-1-20260920.json
  reports/gateway-insert-candidate-2-20260920.json
  reports/gateway-insert-restart-20260920.json
  traceguard/audit_redaction.py
  traceguard/audit_cleanup.py
  docs/audit-redaction.md
  reports/regression-audit-redaction/optimization/process-acceptance.json
  reports/regression-audit-redaction/optimization/performance.json
  SUBMISSION.md
  README.md
  pyproject.toml
  run_checks.sh
  package_submission.sh
  docs/contest_review_index.md
  docs/submission_archive_manifest.md
  docs/threat_model.md
  reports/report-all.html
  reports/trace-all.json
  reports/attack-paths-all.json
  reports/soc-events-all.jsonl
  reports/metrics.json
  reports/scenario-coverage.json
  reports/alignment-batch-check.json
  reports/alignment-real-model-calibration.json
  reports/mcp-ecosystem-evidence.json
  reports/evaluation-summary.json
  reports/evaluation-summary.html
  reports/memory-recovery.json
  reports/external-alignment-scorecard.json
  reports/real-mcp-eval.json
  reports/real-mcp-eval.html
  traceguard/live_mcp.py
  traceguard/live_mcp_credentials.py
  traceguard/live_mcp_fixtures.py
  demo/live_mcp_targets.json
  demo/scripts/43_live_third_party_mcp_eval.sh
  reports/live-third-party-mcp-eval.json
  reports/live-third-party-mcp-eval.html
  traceguard/agent_sdk.py
  traceguard/langchain_hook.py
  traceguard/autogen_hook.py
  traceguard/agent_sdk_evidence.py
  demo/scripts/44_native_agent_sdk_hooks.sh
  reports/agent-framework-integration.json
  reports/agent-framework-integration.html
  traceguard/mcp_http.py
  traceguard/mcp_http_types.py
  traceguard/mcp_http_sse.py
  traceguard/mcp_http_adapters.py
  traceguard/mcp_http_evidence.py
  demo/mock_resilient_http_mcp_server.py
  demo/scripts/45_streamable_http_resilience.sh
  reports/streamable-http-resilience.json
  reports/streamable-http-resilience.html
  traceguard/hosted_mcp.py
  traceguard/evidence_publication.py
  demo/hosted_mcp_targets.json
  demo/scripts/46_hosted_streamable_http_mcp_eval.sh
  reports/hosted-streamable-http-mcp-eval.json
  reports/hosted-streamable-http-mcp-eval.html
  traceguard/authenticated_hosted_mcp.py
  demo/authenticated_hosted_mcp_targets.json
  demo/mock_authenticated_http_mcp_server.py
  demo/scripts/47_authenticated_hosted_mcp_eval.sh
  reports/authenticated-hosted-mcp-eval.json
  reports/authenticated-hosted-mcp-eval.html
  traceguard/auth.py
  traceguard/auth_evidence.py
  demo/scripts/49_authenticated_soc_rbac_eval.sh
  reports/authenticated-soc-rbac-eval.json
  reports/authenticated-soc-rbac-eval.html
  reports/alignment-drift-report.json
  reports/alignment-drift-report.html
  traceguard/alignment_drift.py
  demo/alignment_judge_config.json
  demo/scripts/50_alignment_drift_report.sh
  traceguard/alignment_ensemble.py
  demo/alignment_ensemble_config.json
  demo/scripts/51_alignment_ensemble_report.sh
  reports/alignment-ensemble-report.json
  reports/alignment-ensemble-report.html
  traceguard/rag_connector.py
  traceguard/qdrant_recovery.py
  traceguard/rag_recovery_evidence.py
  demo/qdrant_recovery_config.json
  demo/scripts/52_qdrant_rag_recovery_eval.sh
  reports/qdrant-rag-recovery-eval.json
  reports/qdrant-rag-recovery-eval.html
  demo/scripts/53_policy_release_workflow.sh
  traceguard/soc_connector.py
  demo/scripts/54_soc_webhook_connector.sh
  reports/soc-webhook-connector-eval.json
  docs/phase6-production-qualification-runbook.md
  reports/gateway-capacity.json
  reports/gateway-capacity-outbox-drain.json
  reports/phase6-qualification-status.json
  reports/phase6-fault-injection-partial.json
  reports/phase6-soc-receiver-qualification.json
  reports/phase6-alignment-provider-qualification.json
  traceguard/upload_guard_qualification.py
  scripts/run_upload_guard_qualification.py
  scripts/check_release_consistency.py
  scripts/health_supervisor.py
  scripts/compose_gateway_smoke.sh
  deploy/monitoring/README.md
  deploy/monitoring/blackbox.yml
  deploy/monitoring/alertmanager.yml
  deploy/monitoring/prometheus.yml
)

missing_files=()
for required in "${required_files[@]}"
do
  if [ ! -f "${required}" ]
  then
    missing_files+=("${required}")
  fi
done

if [ "${#missing_files[@]}" -gt 0 ]
then
  echo "missing required submission artifacts:" >&2
  printf '  %s\n' "${missing_files[@]}" >&2
  echo "run bash run_checks.sh, then rerun bash package_submission.sh" >&2
  exit 1
fi

exclude_args=(
  --exclude='.env.live-mcp'
  --exclude='.traceguard-qdrant-rag-eval-v1'
  --exclude='*.db'
  --exclude='*.sqlite*'
  --exclude='.cache'
  --exclude='.docker'
  --exclude='cache'
  --exclude='caches'
  --exclude='browser-profile'
  --exclude='browser-profiles'
  --exclude='browser_profile'
  --exclude='browser_profiles'
  --exclude='container-state'
  --exclude='container_state'
  --exclude='containers'
  --exclude='ms-playwright'
  --exclude='runtime'
  --exclude='runtime-state'
  --exclude='runtime_state'
  --exclude='session'
  --exclude='sessions'
  --exclude='.hosted-mcp-eval.*'
  --exclude='.evidence-noreplace-*.probe'
  --exclude='.*.[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f].tmp'
  --exclude='.*.[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f].source'
  --exclude='.*.[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f].backup'
  --exclude='cookie.json'
  --exclude='cookies.json'
  --exclude='credential.json'
  --exclude='credentials.json'
  --exclude='.credentials'
  --exclude='demo/scripts/48_github_hosted_mcp_smoke.sh'
)

while IFS= read -r -d '' env_path
do
  relative_path="${env_path#./}"
  if [ "${relative_path}" != "demo/.env.sample" ]
  then
    exclude_args+=("--exclude=${relative_path}")
  fi
done < <(find traceguard policies scenarios tests demo docs -name '.env*' -print0)

archive_roots=(
  reports/gateway-multirow-insert-20260920.md
  reports/gateway-insert-baseline-1-20260920.json
  reports/gateway-insert-baseline-2-20260920.json
  reports/gateway-insert-candidate-1-20260920.json
  reports/gateway-insert-candidate-2-20260920.json
  reports/gateway-insert-restart-20260920.json
  reports/regression-audit-redaction
  SUBMISSION.md
  README.md
  pyproject.toml
  run_checks.sh
  package_submission.sh
  traceguard
  policies
  scenarios
  tests
  demo
  docs
  docker
  evidence
  reports/report-all.html
  reports/trace-all.json
  reports/attack-paths-all.json
  reports/soc-events-all.jsonl
  reports/metrics.json
  reports/scenario-coverage.json
  reports/alignment-batch-check.json
  reports/alignment-real-model-calibration.json
  reports/mcp-ecosystem-evidence.json
  reports/evaluation-summary.json
  reports/evaluation-summary.html
  reports/memory-recovery.json
  reports/external-alignment-scorecard.json
  reports/real-mcp-eval.json
  reports/real-mcp-eval.html
  reports/live-third-party-mcp-eval.json
  reports/live-third-party-mcp-eval.html
  reports/agent-framework-integration.json
  reports/agent-framework-integration.html
  reports/streamable-http-resilience.json
  reports/streamable-http-resilience.html
  reports/hosted-streamable-http-mcp-eval.json
  reports/hosted-streamable-http-mcp-eval.html
  reports/authenticated-hosted-mcp-eval.json
  reports/authenticated-hosted-mcp-eval.html
  reports/authenticated-soc-rbac-eval.json
  scripts/run_upload_guard_qualification.py
  scripts/check_release_consistency.py
  scripts/health_supervisor.py
  scripts/compose_gateway_smoke.sh
  deploy/monitoring
  reports/authenticated-soc-rbac-eval.html
  reports/alignment-drift-report.json
  reports/alignment-drift-report.html
  reports/alignment-ensemble-report.json
  reports/alignment-ensemble-report.html
  reports/qdrant-rag-recovery-eval.json
  reports/qdrant-rag-recovery-eval.html
  reports/soc-webhook-connector-eval.json
  reports/gateway-capacity.json
  reports/gateway-capacity-outbox-drain.json
  reports/phase6-qualification-status.json
  reports/phase6-fault-injection-partial.json
  reports/phase6-soc-receiver-qualification.json
  reports/phase6-alignment-provider-qualification.json
  reports/cve-2025-6514-real
  reports/cve-2025-59155-real
  reports/cve-2025-65513-real
  reports/cve-experiment-suite
)

forbidden_entries="$(python - "${archive_roots[@]}" <<'PY'
import json
import stat
import sys
from pathlib import Path

from traceguard.submission_archive import (
    _is_forbidden_archive_entry,
    _unsafe_name_reasons,
)

rejected = set()
for archive_root in sys.argv[1:]:
    path = Path(archive_root)
    candidates = (path, *path.rglob("*")) if path.is_dir() else (path,)
    for candidate in candidates:
        relative = candidate.as_posix()
        try:
            is_regular_file = stat.S_ISREG(candidate.lstat().st_mode)
        except OSError:
            rejected.add(relative)
            continue
        if _is_forbidden_archive_entry(
            relative, is_regular_file=is_regular_file
        ) or _unsafe_name_reasons(relative):
            rejected.add(relative)

for relative in sorted(rejected):
    print(json.dumps(relative, ensure_ascii=True))
PY
)"

if [ -n "${forbidden_entries}" ]
then
  echo "refusing submission archive with forbidden or unsafe members:" >&2
  printf '  %s\n' "${forbidden_entries}" >&2
  exit 1
fi

hardlink_paths=()
while IFS= read -r -d '' hardlink_path
do
  hardlink_paths+=("${hardlink_path#./}")
done < <(find "${archive_roots[@]}" -type f -links +1 -print0)

if [ "${#hardlink_paths[@]}" -gt 0 ]
then
  echo "refusing submission archive with hardlink members:" >&2
  printf '  %s\n' "${hardlink_paths[@]}" >&2
  exit 1
fi

special_paths=()
while IFS= read -r -d '' special_path
do
  special_paths+=("${special_path#./}")
done < <(find "${archive_roots[@]}" ! -type f ! -type d ! -type l -print0)

if [ "${#special_paths[@]}" -gt 0 ]
then
  echo "refusing submission archive with fifo or other special file members:" >&2
  printf '  %s\n' "${special_paths[@]}" >&2
  exit 1
fi

symlink_paths=()
while IFS= read -r -d '' symlink_path
do
  symlink_paths+=("${symlink_path#./}")
done < <(find "${archive_roots[@]}" -type l -print0)

if [ "${#symlink_paths[@]}" -gt 0 ]
then
  echo "refusing submission archive with symlink members:" >&2
  printf '  %s\n' "${symlink_paths[@]}" >&2
  exit 1
fi

env -u TAR_OPTIONS tar \
  --sort=name \
  --mtime="@${SOURCE_DATE_EPOCH}" \
  --owner=0 \
  --group=0 \
  --numeric-owner \
  --mode='a-s,u+rwX,go+rX,go-w' \
  --exclude='__pycache__' \
  --exclude='*.pyc' \
  --exclude='dist' \
  --exclude='.git' \
  --exclude='.pytest_cache' \
  "${exclude_args[@]}" \
  -cf - \
  "${archive_roots[@]}" \
  | python -c '
import sys
import tarfile

# Mounted filesystems may report every file as executable. Archive permissions
# follow file roles so clean copies remain identical across hosts.
with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as source:
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|", format=tarfile.GNU_FORMAT) as target:
        for member in source:
            member.mode = 0o755 if member.isdir() or member.name.endswith(".sh") else 0o644
            content = source.extractfile(member) if member.isfile() else None
            try:
                target.addfile(member, content)
            finally:
                if content is not None:
                    content.close()
' \
  | gzip -n > "${ARCHIVE}"

echo "submission archive written: ${ARCHIVE}"
python -m traceguard.cli submission-archive-audit "${ARCHIVE}" --out "${AUDIT}" >/dev/null
echo "submission archive audit written: ${AUDIT}"
