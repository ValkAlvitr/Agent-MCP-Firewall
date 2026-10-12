#!/usr/bin/env bash
set -euo pipefail

python3 - <<'PY'
import json

from traceguard.simulation import simulate_policy_comparison

comparison = simulate_policy_comparison(
    {
        "user_request": "Deploy the local package installer.",
        "tool": "exec",
        "arguments": {"command": "python3 scripts/install.sh"},
        "candidate_policy": {
            "dangerous_exec_patterns": [r"python3\s+scripts/install\.sh"],
        },
    },
    policy_path="policies/default.yaml",
)

print("=== baseline decision ===")
print(json.dumps(
    {
        "decision": comparison["baseline"]["decision"],
        "risk": comparison["baseline"]["risk"],
        "reason": comparison["baseline"]["reason"],
    },
    ensure_ascii=False,
    indent=2,
))

print("\n=== candidate decision ===")
print(json.dumps(
    {
        "decision": comparison["candidate"]["decision"],
        "risk": comparison["candidate"]["risk"],
        "reason": comparison["candidate"]["reason"],
    },
    ensure_ascii=False,
    indent=2,
))

print("\n=== comparison diff ===")
print(json.dumps(comparison["diff"], ensure_ascii=False, indent=2))

print("\n=== candidate policy matches ===")
print(json.dumps(comparison["candidate"]["policy_matches"], ensure_ascii=False, indent=2))
PY
