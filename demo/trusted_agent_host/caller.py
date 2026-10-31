"""Caller-side driver for the trusted Agent host acceptance.

Runs inside the restricted caller container, one process per operation
(statelessness: the session id round-trips through the runner). Reads the
data-plane token from a mounted 0600 file, verifies the gateway TLS
certificate against the local CA (hostname ``tls``), and answers with one
JSON line per stdin op. Tokens never appear in argv or stdout.
"""
from __future__ import annotations

import json
import socket
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.request import Request, urlopen

SECRETS = Path("/secrets")
ENDPOINT = "https://tls:8766/mcp"

_context = ssl.create_default_context(cafile=str(SECRETS / "ca.crt"))
_opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_context))


def http_post(token: str, payload: dict, sid: str | None):
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + token}
    if sid:
        headers["Mcp-Session-Id"] = sid
    request = Request(ENDPOINT, data=json.dumps(payload).encode(), headers=headers,
                      method="POST")
    try:
        response = _opener.open(request, timeout=8)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        body = response.read()
        return {
            "status": response.status,
            "sid": response.headers.get("Mcp-Session-Id"),
            "body": json.loads(body) if body else {},
        }


def probe(host: str, port: int) -> dict:
    try:
        with socket.create_connection((host, port), timeout=3):
            return {"reachable": True, "error": None}
    except socket.gaierror as error:
        return {"reachable": False, "error": "dns_failure", "detail": type(error).__name__}
    except OSError as error:
        return {"reachable": False, "error": "connection_failed",
                "detail": repr(error)[:160]}


def main():
    for line in sys.stdin:
        try:
            op = json.loads(line)
        except ValueError:
            print(json.dumps({"ok": False, "error": "bad_op"}), flush=True)
            continue
        kind = op.get("op")
        if kind == "probe":
            print(json.dumps({"ok": True,
                              "probe": probe(str(op["host"]), int(op["port"]))}),
                  flush=True)
            continue
        try:
            token = (SECRETS / str(op.get("token_file", ""))).read_text().strip()
        except OSError:
            token = ""
        sid = op.get("sid") or None
        if not token:
            print(json.dumps({"ok": False, "error": "no_token"}), flush=True)
        elif kind == "init":
            result = http_post(token, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                       "params": op.get("params", {})}, None)
            print(json.dumps({"ok": result["status"] == 200, "result": result}), flush=True)
        elif kind == "call":
            result = http_post(token, {"jsonrpc": "2.0", "id": op.get("id", 2),
                                       "method": "tools/call",
                                       "params": op.get("params", {})}, sid)
            print(json.dumps({"ok": True, "result": result}), flush=True)
        elif kind == "list":
            result = http_post(token, {"jsonrpc": "2.0", "id": op.get("id", 3),
                                       "method": "tools/list", "params": {}}, sid)
            print(json.dumps({"ok": True, "result": result}), flush=True)
        else:
            print(json.dumps({"ok": False, "error": "unknown_op"}), flush=True)


if __name__ == "__main__":
    main()
