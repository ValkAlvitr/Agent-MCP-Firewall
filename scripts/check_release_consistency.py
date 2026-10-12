#!/usr/bin/env python3
"""Check release metadata, fixture counts and archive freshness."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile

ROOT = Path(__file__).resolve().parents[1]


def check() -> dict:
    fixtures = sorted((ROOT / "scenarios/fixtures").glob("*.json"))
    metrics = json.loads((ROOT / "reports/metrics.json").read_text())
    submission = (ROOT / "SUBMISSION.md").read_text(encoding="utf-8")
    declared = [int(v) for v in re.findall(r"(\d+) 个(?:可回放)?场景", submission)]
    archive = ROOT / "dist/traceguard-mcp-submission.tar.gz"
    findings = []
    if metrics.get("total_scenarios") != len(fixtures):
        findings.append("reports/metrics.json total_scenarios differs from fixture count")
    if declared and max(declared) != len(fixtures):
        findings.append("SUBMISSION.md scenario count differs from fixture count")
    if archive.exists():
        source_mtime = max(p.stat().st_mtime for p in
                           [ROOT / "SUBMISSION.md", ROOT / "README.md", ROOT / "pyproject.toml"])
        if archive.stat().st_mtime < source_mtime:
            findings.append("dist archive is older than release metadata")
    members = []
    if archive.exists():
        with tarfile.open(archive, "r:gz") as handle:
            members = handle.getnames()
    required = {"traceguard/cli.py", "traceguard/gateway_http.py", "tests/test_gateway_http.py"}
    missing = sorted(required - set(members))
    if missing:
        findings.append("dist archive misses required runtime members: " + ", ".join(missing))
    return {
        "schema_version": "traceguard_release_consistency.v1",
        "passed": not findings,
        "fixture_count": len(fixtures),
        "metrics_total_scenarios": metrics.get("total_scenarios"),
        "submission_declared_counts": declared,
        "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest() if archive.exists() else None,
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json-out", default="")
    args = parser.parse_args()
    result = check()
    print(json.dumps(result, indent=2, ensure_ascii=True))
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
