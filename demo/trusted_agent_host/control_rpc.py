"""Control-plane RPC helper: real HTTP login and approval decisions.

Runs inside the control container against its localhost console so the
runner never needs a route to the control network. One JSON line in, one
JSON line out; passwords arrive via stdin, never argv.
"""
from __future__ import annotations

import json
import sys
import urllib.error
from urllib.request import Request, urlopen

BASE = "http://127.0.0.1:8765"


def call(method: str, path: str, token: str | None, payload: dict | None = None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    data = json.dumps(payload).encode() if payload is not None else None
    request = Request(BASE + path, data=data, headers=headers, method=method)
    try:
        response = urlopen(request, timeout=8)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        body = response.read()
        return {"status": response.status, "body": json.loads(body) if body else {}}


def main():
    for line in sys.stdin:
        try:
            op = json.loads(line)
        except ValueError:
            print(json.dumps({"ok": False, "error": "bad_op"}), flush=True)
            continue
        kind = op.get("op")
        if kind == "login":
            result = call("POST", "/api/auth/login", None,
                          {"username": op["username"], "password": op["password"]})
            token = result["body"].get("token") if result["status"] == 200 else None
            print(json.dumps({"ok": result["status"] == 200, "status": result["status"],
                              "token": token}), flush=True)
        elif kind == "create_user":
            result = call("POST", "/api/users", op.get("admin_token"),
                          {"username": op["username"], "password": op["password"],
                           "role": op.get("role", "developer")})
            print(json.dumps({"ok": result["status"] in (200, 201),
                              "status": result["status"]}), flush=True)
        elif kind in ("approve", "deny"):
            action = "approve" if kind == "approve" else "deny"
            result = call("POST", f"/api/approvals/{op['approval_id']}/{action}",
                          op.get("token"), {})
            print(json.dumps({"ok": result["status"] == 200, "status": result["status"],
                              "body": result["body"]}), flush=True)
        elif kind == "approval":
            result = call("GET", f"/api/approvals/{op['approval_id']}", op.get("token"))
            print(json.dumps({"ok": result["status"] == 200, "status": result["status"],
                              "body": result["body"]}), flush=True)
        elif kind == "approval_anonymous":
            result = call("POST", f"/api/approvals/{op['approval_id']}/approve", None, {})
            print(json.dumps({"ok": False, "status": result["status"]}), flush=True)
        else:
            print(json.dumps({"ok": False, "error": "unknown_op"}), flush=True)


if __name__ == "__main__":
    main()
