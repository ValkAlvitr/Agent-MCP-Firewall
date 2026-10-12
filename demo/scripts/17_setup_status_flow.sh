#!/usr/bin/env bash
set -euo pipefail

python3 - <<'PY'
import json
import tempfile
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from traceguard.server import _make_handler

AUTH_TOKEN = ""

def request(base_url, path, *, method="GET", payload=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if AUTH_TOKEN:
        headers["Authorization"] = f"Bearer {AUTH_TOKEN}"
    req = Request(base_url + path, data=data, method=method, headers=headers)
    with urlopen(req, timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))


def request_allow_error(base_url, path, *, method="GET", payload=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if AUTH_TOKEN:
        headers["Authorization"] = f"Bearer {AUTH_TOKEN}"
    req = Request(base_url + path, data=data, method=method, headers=headers)
    try:
        with urlopen(req, timeout=10) as response:
            return {"status": response.status, "body": json.loads(response.read().decode("utf-8"))}
    except HTTPError as exc:
        return {"status": exc.code, "body": json.loads(exc.read().decode("utf-8"))}


with tempfile.TemporaryDirectory() as tmpdir:
    root = Path(tmpdir)
    config_path = root / ".cursor" / "mcp.json"
    raw_config_path = root / ".cursor" / "raw.mcp.json"
    invalid_config_path = root / ".cursor" / "invalid.mcp.json"
    config_path.parent.mkdir(parents=True)
    config_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "mock-setup": {
                        "command": "python3",
                        "args": ["demo/mock_mcp_server.py"],
                    }
                }
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    raw_config_path.write_text(
        json.dumps({"mcpServers": {"raw": {"command": "python3", "args": ["demo/mock_mcp_server.py"]}}}) + "\n",
        encoding="utf-8",
    )
    invalid_config_path.write_text('{"mcpServers": ', encoding="utf-8")

    server = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        _make_handler(
            root / "traceguard.db",
            auth_bootstrap_username="admin",
            auth_bootstrap_password="demo-setup-password-17",
        ),
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        login = request(
            base_url,
            "/api/auth/login",
            method="POST",
            payload={"username": "admin", "password": "demo-setup-password-17"},
        )
        AUTH_TOKEN = login["token"]
        print("=== discover client configs ===")
        discovered = request(base_url, f"/api/mcp-client-configs?home={tmpdir}&include_missing=1")
        print(
            json.dumps(
                {
                    "candidate_count": len(discovered["configs"]),
                    "existing_count": sum(1 for item in discovered["configs"] if item["exists"]),
                },
                indent=2,
            )
        )

        print()
        print("=== setup status before protection ===")
        before = request(base_url, f"/api/setup/status?home={tmpdir}")
        print(json.dumps(before["setup"]["checks"], indent=2))
        print("next_action:", before["setup"]["next_action"])

        print()
        print("=== dry-run protected install ===")
        dry_run = request(
            base_url,
            "/api/mcp-client-configs/install",
            method="POST",
            payload={"path": str(config_path), "user_request": "Read project documents", "dry_run": True},
        )
        print(json.dumps(dry_run["install"]["protected_config"], indent=2))

        print()
        print("=== install protected config with auto-probe ===")
        installed = request(
            base_url,
            "/api/mcp-client-configs/install",
            method="POST",
            payload={
                "path": str(config_path),
                "home": tmpdir,
                "user_request": "Read project documents",
                "auto_probe": True,
                "verify_proxy": True,
            },
        )
        probe_results = installed["install"]["probe_results"]
        proxy_results = installed["install"]["proxy_verify_results"]
        print(
            json.dumps(
                {
                    "backup_path": installed["install"]["backup_path"],
                    "probe_ok": probe_results[0]["test"]["ok"],
                    "protected_proxy_ok": proxy_results[0]["test"]["ok"],
                    "setup_ready": installed["install"]["setup"]["ready"],
                },
                indent=2,
            )
        )

        print()
        print("=== verify installed protected config ===")
        verified = request(
            base_url,
            "/api/mcp-client-configs/verify",
            method="POST",
            payload={"path": str(config_path)},
        )
        print(
            json.dumps(
                {
                    "verify_ok": verified["verify"]["ok"],
                    "protected_proxy_ok": verified["verify"]["proxy_verify_results"][0]["test"]["ok"],
                },
                indent=2,
            )
        )

        print()
        print("=== failed verify diagnostic ===")
        failed = request_allow_error(
            base_url,
            "/api/mcp-client-configs/verify",
            method="POST",
            payload={"path": str(raw_config_path)},
        )
        print(
            json.dumps(
                {
                    "status": failed["status"],
                    "category": failed["body"]["diagnostic"]["category"],
                    "recommended_action": failed["body"]["diagnostic"]["recommended_action"],
                    "suggestion": failed["body"]["diagnostic"]["suggestion"],
                },
                indent=2,
            )
        )

        print()
        print("=== failed install invalid JSON diagnostic ===")
        invalid = request_allow_error(
            base_url,
            "/api/mcp-client-configs/install",
            method="POST",
            payload={"path": str(invalid_config_path)},
        )
        print(
            json.dumps(
                {
                    "status": invalid["status"],
                    "category": invalid["body"]["diagnostic"]["category"],
                    "recommended_action": invalid["body"]["diagnostic"]["recommended_action"],
                    "suggestion": invalid["body"]["diagnostic"]["suggestion"],
                },
                indent=2,
            )
        )

        print()
        print("=== failed restore missing backup diagnostic ===")
        missing_backup = config_path.with_name("mcp.json.traceguard-backup-missing")
        missing = request_allow_error(
            base_url,
            "/api/mcp-client-configs/restore",
            method="POST",
            payload={"path": str(config_path), "backup_path": str(missing_backup)},
        )
        print(
            json.dumps(
                {
                    "status": missing["status"],
                    "category": missing["body"]["diagnostic"]["category"],
                    "recommended_action": missing["body"]["diagnostic"]["recommended_action"],
                    "suggestion": missing["body"]["diagnostic"]["suggestion"],
                },
                indent=2,
            )
        )

        print()
        print("=== restore original backup ===")
        restored = request(
            base_url,
            "/api/mcp-client-configs/restore",
            method="POST",
            payload={
                "path": str(config_path),
                "backup_path": installed["install"]["backup_path"],
            },
        )
        print(json.dumps({"restored": bool(restored["restore"]["backup_path"])}, indent=2))

        print()
        print("=== setup status after protection ===")
        after = request(base_url, f"/api/setup/status?home={tmpdir}")
        print(json.dumps({"ready_after_restore": after["setup"]["ready"], "next_action": after["setup"]["next_action"]}, indent=2))

        print()
        print("=== setup report export summary ===")
        report_payload = request(base_url, "/api/setup/report?limit=8")
        report = report_payload["report"]
        print(
            json.dumps(
                {
                    "ready": report["ready"],
                    "diagnostic_count": report["operation_summary"]["diagnostic_count"],
                    "category_counts": report["operation_summary"]["category_counts"],
                    "recommended_action_counts": report["operation_summary"]["recommended_action_counts"],
                },
                indent=2,
            )
        )

        print()
        print("=== setup operation history ===")
        operations = request(base_url, "/api/setup/operations?limit=8")
        print(
            json.dumps(
                [
                    {
                        "operation": item["operation"],
                        "status": item["status"],
                        "target_path": item["target_path"],
                        "detail": {
                            key: item["detail"].get(key)
                            for key in (
                                "backup_path",
                                "candidate_count",
                                "diagnostic",
                                "existing_count",
                                "protected_entry_count",
                                "proxy_verify_ok_count",
                            )
                            if key in item["detail"]
                        },
                    }
                    for item in operations["operations"]
                ],
                indent=2,
            )
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
PY
