#!/usr/bin/env bash
set -euo pipefail

python3 - <<'PY'
import json
from pathlib import Path

from traceguard.mcp_proxy import MCPGuardProxy
from traceguard.mcp_stdio import EchoBackend, MCPStdioProxy
from traceguard.store import AuditStore

db_path = Path("data/approval-demo.db")
db_path.parent.mkdir(parents=True, exist_ok=True)
if db_path.exists():
    db_path.unlink()

store = AuditStore(db_path)
session_id = store.create_session(
    kind="mcp_stdio",
    name="pending-approval-demo",
    user_request="Inspect project configuration.",
)
proxy = MCPStdioProxy(
    guard=MCPGuardProxy(),
    backend=EchoBackend(),
    user_request="Inspect project configuration.",
    audit_store=store,
    session_id=session_id,
)

request = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {"name": "fs.read", "arguments": {"path": ".env.sample"}},
}

paused = proxy.handle_request(request)
print("=== pending response ===")
print(json.dumps(paused, ensure_ascii=False, indent=2))

approval_id = paused["error"]["data"]["approval_id"]
store.decide_pending_approval(approval_id, "approved", decided_by="demo-script")

retry = {
    **request,
    "id": 2,
    "params": {**request["params"], "_traceguard_approval_id": approval_id},
}
forwarded = proxy.handle_request(retry)
print("\n=== approved retry response ===")
print(json.dumps(forwarded, ensure_ascii=False, indent=2))

print("\n=== approval status ===")
print(json.dumps(store.get_pending_approval(approval_id), ensure_ascii=False, indent=2))
store.close()
PY
