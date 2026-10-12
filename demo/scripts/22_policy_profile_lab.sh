#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

echo "=== Policy Profile Lab ==="
echo "Goal: list, export, and save policy profiles to show editable policy management."
echo

python3 -m traceguard.cli policy list
echo

python3 -m traceguard.cli policy export strict --out "${tmpdir}/strict-export.json"
python3 -m traceguard.cli policy export balanced --out "${tmpdir}/balanced-export.json"

python3 - "${tmpdir}/strict-export.json" "${tmpdir}/balanced-export.json" <<'PY'
import json
import sys

strict = json.load(open(sys.argv[1], encoding="utf-8"))
balanced = json.load(open(sys.argv[2], encoding="utf-8"))
print(json.dumps(
    {
        "strict_sensitive_paths": len(strict["sensitive_paths"]),
        "balanced_sensitive_paths": len(balanced["sensitive_paths"]),
        "strict_exec_patterns": len(strict["dangerous_exec_patterns"]),
        "balanced_exec_patterns": len(balanced["dangerous_exec_patterns"]),
    },
    indent=2,
))
PY

python3 - "${tmpdir}/custom-policy.json" <<'PY'
import json
import sys
from pathlib import Path

path = Path(sys.argv[1])
payload = {
    "sensitive_paths": [".env", "~/.ssh/*"],
    "secret_keys": ["token", "authorization"],
    "dangerous_exec_patterns": ["curl.*\\|\\s*bash", "base64.*\\|\\s*bash"],
}
path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY
python3 -m traceguard.cli policy save "${tmpdir}/custom-policy.json" --input "${tmpdir}/custom-policy.json"

echo
echo "=== output artifacts ==="
echo "strict export: ${tmpdir}/strict-export.json"
echo "balanced export: ${tmpdir}/balanced-export.json"
