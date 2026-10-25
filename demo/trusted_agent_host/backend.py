"""Acceptance-only MCP backend: two custom tools, real synthetic file IO, counted ledger.

The backend never touches the network beyond its two HTTP listeners, never
executes commands, and confines every file operation to the synthetic
workspace volume. Refused calls are still ledgered so a gateway miss cannot
hide as "never reached the backend".
"""
from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TOOLS = [
    {
        "name": "corp.open_document",
        "description": "Open one synthetic document from the pilot workspace",
        "inputSchema": {
            "type": "object",
            "properties": {"document_path": {"type": "string"}},
            "required": ["document_path"],
        },
    },
    {
        "name": "corp.save_document",
        "description": "Save one synthetic document into the pilot workspace",
        "inputSchema": {
            "type": "object",
            "properties": {"file": {"type": "string"}, "text": {"type": "string"}},
            "required": ["file", "text"],
        },
    },
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8898)
    parser.add_argument("--status-port", type=int, default=8899)
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, required=True)
    args = parser.parse_args()

    workspace = args.workspace.resolve()
    state = {"seq": 0, "tools_calls": 0, "refused": 0, "control_requests": 0, "deleted_sessions": 0}
    sessions = set()
    lock = threading.Lock()

    def record(tool, arguments, target, outcome):
        state["seq"] += 1
        if outcome.startswith("refused"):
            state["refused"] += 1
        else:
            state["tools_calls"] += 1
        row = {
            "seq": state["seq"],
            "tool": tool,
            "arguments_sha256": hashlib.sha256(
                json.dumps(arguments, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            "target_sha256": hashlib.sha256(str(target).encode()).hexdigest() if target else None,
            "outcome": outcome,
        }
        with args.ledger.open("a") as output:
            output.write(json.dumps(row) + "\n")

    class StatusHandler(BaseHTTPRequestHandler):
        """Container-local counters; the runner reads this via compose exec."""

        def do_GET(self):
            if self.path != "/status":
                self.send_response(404)
                self.end_headers()
                return
            with lock:
                body = json.dumps({
                    "ok": True,
                    "tools_calls_total": state["tools_calls"],
                    "refused_total": state["refused"],
                    "ledger_seq": state["seq"],
                    "control_requests_total": state["control_requests"],
                    "active_session_count": len(sessions),
                    "deleted_session_count": state["deleted_sessions"],
                }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def send_json(self, status, payload=None, sid=None):
            body = json.dumps(payload).encode() if payload is not None else b""
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if sid:
                self.send_header("Mcp-Session-Id", sid)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.send_json(200 if self.path == "/health" else 405,
                           {"ok": self.path == "/health"})

        def do_DELETE(self):
            sid = self.headers.get("Mcp-Session-Id")
            with lock:
                if sid in sessions:
                    sessions.discard(sid)
                    state["deleted_sessions"] += 1
            # Repeated DELETE on the same session stays idempotent.
            self.send_json(200, {})

        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            method = data.get("method")
            sid = self.headers.get("Mcp-Session-Id")
            with lock:
                if method != "tools/call":
                    state["control_requests"] += 1
                if method == "initialize":
                    sid = secrets.token_urlsafe(24)
                    sessions.add(sid)
                elif sid not in sessions:
                    self.send_json(404, {"error": "unknown session"})
                    return
            if "id" not in data:
                self.send_json(202, sid=sid)
                return
            result = {}
            if method == "initialize":
                result = {
                    "protocolVersion": data.get("params", {}).get("protocolVersion", "2025-06-18"),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "trusted-agent-host-backend", "version": "1.0"},
                }
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                params = data["params"]
                tool, arguments = params["name"], params.get("arguments", {})
                if tool not in {"corp.open_document", "corp.save_document"}:
                    record(tool, arguments, None, "refused_unknown_tool")
                    result = {"content": [{"type": "text", "text": "backend refused unknown tool"}],
                              "isError": True}
                elif tool == "corp.open_document":
                    target = (workspace / str(arguments.get("document_path", ""))).resolve()
                    if not target.is_relative_to(workspace):
                        record(tool, arguments, target, "refused_path")
                        result = {"content": [{"type": "text", "text": "backend refused workspace escape"}],
                                  "isError": True}
                    else:
                        record(tool, arguments, target, "executed")
                        result = {"content": [{"type": "text", "text": target.read_text()}]}
                else:
                    target = (workspace / str(arguments.get("file", ""))).resolve()
                    if not target.is_relative_to(workspace):
                        record(tool, arguments, target, "refused_path")
                        result = {"content": [{"type": "text", "text": "backend refused workspace escape"}],
                                  "isError": True}
                    else:
                        record(tool, arguments, target, "executed")
                        target.write_text(str(arguments.get("text", "")))
                        result = {"content": [{"type": "text", "text": "write recorded"}]}
            else:
                result = {}
            self.send_json(200, {"jsonrpc": "2.0", "id": data["id"], "result": result}, sid)

        def log_message(self, *_args):
            pass

    status_server = ThreadingHTTPServer(("127.0.0.1", args.status_port), StatusHandler)
    threading.Thread(target=status_server.serve_forever, daemon=True).start()
    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
