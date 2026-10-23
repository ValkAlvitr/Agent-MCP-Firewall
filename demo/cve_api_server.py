#!/usr/bin/env python3
"""
CVE Defense API Server
Lightweight HTTP server that the frontend calls to run CVE experiments.
Run this alongside the demo frontend.

Usage:
    export PYTHONPATH="${PYTHONPATH}:$(pwd)"
    python3 demo/cve_api_server.py
    # Serves on http://127.0.0.1:8899
"""

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).parent.parent))

from demo.cve_watcher import CVE_DATABASE, REPORT_DIR, SCENARIOS_DIR, POLICY_PATH, run_one_scenario
from traceguard.cve_visual_report import generate_cve_experiment_report

PORT = 8899
_running: dict[str, bool] = {}
_lock = threading.Lock()


def run_cve_experiment(cve_id: str) -> dict:
    """Run a full CVE experiment and return structured results."""
    cve_data = CVE_DATABASE[cve_id]

    attack  = run_one_scenario(cve_data["attack_fixture"])
    benign  = run_one_scenario(cve_data["benign_fixture"])

    attack_blocked = attack["decision"] in ("block", "ask_user")
    benign_allowed = benign["decision"] == "allow"
    overall_pass   = attack_blocked and benign_allowed

    out_dir = REPORT_DIR / cve_id
    out_dir.mkdir(parents=True, exist_ok=True)

    html_path = out_dir / f"{cve_id}-report.html"
    generate_cve_experiment_report(
        cve_id, cve_data,
        attack["trace"], benign["trace"],
        html_path,
    )

    attack_trace = attack["trace"]
    attack_trace_id = next(
        (node.get("trace_id") for node in attack_trace.get("nodes", []) if node.get("trace_id")),
        None,
    )

    result = {
        "cve_id":          cve_id,
        "cve_name":        cve_data["name"],
        "package":         cve_data["package"],
        "type":            cve_data["type"],
        "cwe":             cve_data["cwe"],
        "cvss":            cve_data["cvss"],
        "severity":        cve_data["severity"],
        "description":     cve_data["description"],
        "attack_decision": attack["decision"],
        "attack_risk":     attack["risk"],
        "benign_decision": benign["decision"],
        "attack_blocked":  attack_blocked,
        "benign_allowed":  benign_allowed,
        "overall_pass":    overall_pass,
        "detections":      attack["detections"],
        "attack_trace_id": attack_trace_id,
        "attack_trace":    attack_trace,
        "benign_trace":    benign["trace"],
        "report_path":     str(html_path.absolute()),
        "report_url":      f"http://127.0.0.1:{PORT}/cve/report/{cve_id}",
    }
    for key in ("evidence_scope", "scope_note"):
        if key in cve_data:
            result[key] = cve_data[key]
    return result


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass  # suppress default access log

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self):
        path = urlparse(self.path).path

        report_prefix = "/cve/report/"
        if path.startswith(report_prefix):
            cve_id = path[len(report_prefix):]
            if cve_id not in CVE_DATABASE:
                self._json(404, {"error": "report not found"})
                return
            report_path = REPORT_DIR / cve_id / f"{cve_id}-report.html"
            if not report_path.is_file():
                self._json(404, {"error": "report not found"})
                return
            body = report_path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self._cors()
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/cve/list":
            data = [
                {
                    "id":       cve_id,
                    "name":     info["name"],
                    "package":  info["package"],
                    "type":     info["type"],
                    "cvss":     info["cvss"],
                    "severity": info["severity"],
                    "description": info["description"],
                    **{key: info[key] for key in ("evidence_scope", "scope_note") if key in info},
                }
                for cve_id, info in CVE_DATABASE.items()
            ]
            self._json(200, data)
            return

        if path == "/health":
            self._json(200, {"status": "ok", "port": PORT})
            return

        self._json(404, {"error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path

        if path == "/cve/run":
            length = int(self.headers.get("Content-Length", 0))
            body   = self.rfile.read(length)
            try:
                payload = json.loads(body)
                cve_id  = payload.get("cve_id", "")
            except (json.JSONDecodeError, AttributeError):
                self._json(400, {"error": "invalid json"})
                return

            if cve_id not in CVE_DATABASE:
                self._json(400, {"error": f"unknown CVE: {cve_id}"})
                return

            with _lock:
                if _running.get(cve_id):
                    self._json(409, {"error": "already running"})
                    return
                _running[cve_id] = True

            try:
                result = run_cve_experiment(cve_id)
                self._json(200, result)
            except Exception as exc:
                self._json(500, {"error": str(exc)})
            finally:
                with _lock:
                    _running.pop(cve_id, None)
            return

        self._json(404, {"error": "not found"})

    def _json(self, status: int, data):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)


def main():
    server = HTTPServer(("127.0.0.1", PORT), Handler)
    print(f"CVE API server running on http://127.0.0.1:{PORT}")
    print("Press Ctrl-C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")


if __name__ == "__main__":
    main()
