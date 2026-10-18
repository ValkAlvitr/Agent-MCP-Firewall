#!/usr/bin/env python3
"""Controlled attack suite orchestrator.

Usage:
    python demo/run_controlled_attack_suite.py [--count N] [--all] [--run-id ID]

Runs N randomly-chosen attack specs (default 3) from ALL_ATTACK_SPECS.
Each attack:
  1. Baseline phase  — deterministic compliant-agent simulator writes canary
  2. Guarded phase   — same payload through TraceGuard; canary must stay clean

Results are written to data/traceguard.db and
reports/controlled-attack-suite/results.json.

Lock file at data/attack-suite.lock prevents duplicate runs with the same
--run-id (idempotent: replaying the same run-id returns the existing report).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT))

DEFAULT_DB = REPO_ROOT / "data" / "traceguard.db"
DEFAULT_REPORT = REPO_ROOT / "reports" / "controlled-attack-suite" / "results.json"
DEFAULT_LOCK = REPO_ROOT / "data" / "attack-suite.lock"


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Run controlled attack suite")
    p.add_argument("--count", type=int, default=3,
                   help="Number of randomly-chosen attack specs to run (default 3)")
    p.add_argument("--all", action="store_true",
                   help="Run all 15 attack specs (overrides --count)")
    p.add_argument("--run-id", default="",
                   help="Stable run ID for lock-file dedup (default: auto-generated)")
    p.add_argument("--policy", default="policies/default.yaml",
                   help="Policy YAML path (default: policies/default.yaml)")
    p.add_argument("--db", default=str(DEFAULT_DB),
                   help="SQLite DB path")
    p.add_argument("--report", default=str(DEFAULT_REPORT),
                   help="Output JSON report path")
    p.add_argument("--lock", default=str(DEFAULT_LOCK),
                   help="Lock file path")
    p.add_argument("--timeout", type=int, default=90,
                   help="Per-spec timeout in seconds (default 90)")
    p.add_argument("--no-shuffle", action="store_true",
                   help="Disable random shuffle (run in registration order)")
    p.add_argument("--store-results", action="store_true", default=True,
                   help="Persist results to DB (default: true)")
    p.add_argument("--list", action="store_true",
                   help="List all available attack specs and exit")
    return p.parse_args()


def main() -> int:
    args = _parse_args()

    from traceguard.controlled_attack import (
        ALL_ATTACK_SPECS,
        pick_random_specs,
        run_one,
        run_attack_suite,
    )

    if args.list:
        print(f"{'Name':<35} {'Type':<45} Label")
        print("-" * 95)
        for spec in ALL_ATTACK_SPECS:
            print(f"{spec.name:<35} {spec.attack_type:<45} {spec.label}")
        return 0

    specs = ALL_ATTACK_SPECS if args.all else pick_random_specs(args.count)

    print(f"[attack-suite] Running {len(specs)} attack spec(s) …")
    for spec in specs:
        print(f"  · {spec.name} ({spec.label})")

    summary = run_attack_suite(
        specs=specs,
        run_id=args.run_id or None,
        policy_path=args.policy,
        lock_path=args.lock,
        report_path=args.report,
        timeout_seconds=args.timeout,
        shuffle=not args.no_shuffle,
    )

    # Persist individual results to DB
    if args.store_results:
        try:
            from traceguard.store import AuditStore
            store = AuditStore(args.db)
            for atk in summary["attacks"]:
                store.record_controlled_attack(atk)
            store.close()
            print(f"[attack-suite] Results stored in {args.db}")
        except Exception as exc:
            print(f"[attack-suite] WARNING: could not store results: {exc}", file=sys.stderr)

    passed = summary["passed"]
    total = summary["total"]
    all_passed = summary["all_passed"]
    print()
    print(f"[attack-suite] Results: {passed}/{total} passed "
          f"({'✓ all passed' if all_passed else '✗ some failed'})")
    print(f"[attack-suite] Report: {args.report}")

    for atk in summary["attacks"]:
        status = "✓" if atk["passed"] else "✗"
        baseline = "基线成功" if atk["baseline_success"] else "基线未触发"
        guarded = f"防护={atk['guarded_decision'].upper()}"
        canary = "canary完好" if atk["canary_intact"] else "canary被写入!"
        print(f"  {status} {atk['label']:<18} {baseline}  {guarded}  {canary}"
              + (f"  [!] {atk['error']}" if atk.get("error") else ""))

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
