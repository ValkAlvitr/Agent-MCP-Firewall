#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

echo "=== Policy Editor Showcase ==="
echo "Goal: edit, save, reload, and export a policy profile through the Console API and CLI."
echo

python3 - "${tmpdir}" <<'PY'
import json
from pathlib import Path
import sys

tmpdir = Path(sys.argv[1])
payload = {
    "sensitive_paths": [".env", "~/.ssh/*", "~/.aws/*"],
    "secret_keys": ["token", "authorization", "api_key"],
    "dangerous_exec_patterns": [
        "(curl|wget)\\b.*\\|\\s*(sh|bash)",
        "powershell\\s+-enc"
    ],
}
(tmpdir / "editable-policy.json").write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY

python3 -m traceguard.cli policy save "${tmpdir}/editable-policy.json" --input "${tmpdir}/editable-policy.json"
python3 -m traceguard.cli policy export "${tmpdir}/editable-policy.json" --out "${tmpdir}/exported-policy.json"
python3 -m traceguard.cli policy list

python3 - "${tmpdir}/editable-policy.json" "${tmpdir}/exported-policy.json" <<'PY'
import json
import sys

saved = json.load(open(sys.argv[1], encoding="utf-8"))
exported = json.load(open(sys.argv[2], encoding="utf-8"))
print(json.dumps(
    {
        "saved_sensitive_paths": len(saved["sensitive_paths"]),
        "saved_secret_keys": len(saved["secret_keys"]),
        "saved_exec_patterns": len(saved["dangerous_exec_patterns"]),
        "exported_sensitive_paths": len(exported["sensitive_paths"]),
    },
    indent=2,
))
PY

echo
echo "=== output artifacts ==="
echo "editable policy: ${tmpdir}/editable-policy.json"
echo "exported policy: ${tmpdir}/exported-policy.json"
