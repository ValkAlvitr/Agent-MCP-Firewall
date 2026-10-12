#!/usr/bin/env bash
set -euo pipefail

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

db_path="${tmpdir}/traceguard.db"

echo "=== MCP Tool Provenance Showcase ==="
echo "Goal: hash MCP tool descriptions/schemas and detect tool-description drift across probes."
echo

python3 - "${db_path}" <<'PY'
import json
import sys
from pathlib import Path

from traceguard.server import test_mcp_stdio_server
from traceguard.store import AuditStore

db_path = Path(sys.argv[1])
store = AuditStore(db_path)
try:
    server_id = store.create_mcp_server(
        name="mock-provenance",
        command="python3",
        args=["demo/mock_mcp_server.py"],
    )

    first_probe = test_mcp_stdio_server(
        command="python3",
        args=["demo/mock_mcp_server.py"],
        name="mock-provenance",
    )
    baseline = store.record_mcp_server_test(server_id, first_probe)
    provenance = baseline["last_test"]["traceguard"]["tool_provenance"]

    print("=== baseline provenance ===")
    print(json.dumps(
        {
            "tool_count": baseline["last_test"]["tool_count"],
            "sample": provenance[0],
            "tool_drift": baseline["last_test"]["tool_drift"],
        },
        indent=2,
    ))

    drift_probe = {
        **first_probe,
        "traceguard": {
            **first_probe["traceguard"],
            "tool_provenance": [
                {
                    **item,
                    "description_sha256": ("f" * 64 if index == 0 else item["description_sha256"]),
                }
                for index, item in enumerate(first_probe["traceguard"]["tool_provenance"])
            ],
        },
    }
    drifted = store.record_mcp_server_test(server_id, drift_probe)

    print("\n=== drift detection ===")
    print(json.dumps(drifted["last_test"]["tool_drift"], indent=2))
    if not drifted["last_test"]["tool_drift"]["has_drift"]:
        raise SystemExit("expected tool provenance drift")
finally:
    store.close()
PY

echo
echo "=== output artifacts ==="
echo "audit db: ${db_path}"
