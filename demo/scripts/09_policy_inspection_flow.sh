#!/usr/bin/env bash
set -euo pipefail

python3 - <<'PY'
import json

from traceguard.policy_inspector import inspect_policy

policy = inspect_policy("policies/default.yaml")

print("=== policy summary ===")
print(json.dumps(policy["summary"], ensure_ascii=False, indent=2))

print("\n=== validation ===")
print(json.dumps({"ok": policy["ok"], "errors": policy["errors"], "warnings": policy["warnings"]}, ensure_ascii=False, indent=2))

print("\n=== decision rules ===")
for rule in policy["rule_explanations"]:
    print(f"{rule['rule_id']}: {rule['decision']} / {rule['risk']} / {rule['source']}")

print("\n=== configured sensitive paths ===")
for path in policy["config"]["sensitive_paths"]:
    print(path)
PY
