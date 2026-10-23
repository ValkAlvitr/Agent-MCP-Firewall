from __future__ import annotations

import http.client
import json
import tempfile
import threading
import unittest
from pathlib import Path

from demo import auth_server, cve_api_server, run_all_cve_experiments
from demo.cve_watcher import CVE_DATABASE
from demo.run_single_cve_experiment import CVE_DATABASE as SINGLE_RUNNER_DATABASE


REMOVED_CVES = ("CVE-2024-49035", "CVE-2025-53773")


class CveDemoFlowTests(unittest.TestCase):
    def test_removed_cases_are_not_registered_for_execution(self):
        for database in (
            CVE_DATABASE,
            cve_api_server.CVE_DATABASE,
            auth_server.CVE_DATABASE,
            SINGLE_RUNNER_DATABASE,
        ):
            for cve_id in REMOVED_CVES:
                with self.subTest(database=database, cve_id=cve_id):
                    self.assertNotIn(cve_id, database)
        self.assertFalse(set(REMOVED_CVES) & set(run_all_cve_experiments.CVE_LIST))
        self.assertIn("CVE-2025-6514", CVE_DATABASE)

    def test_removed_attack_sources_controls_and_reports_are_deleted(self):
        root = Path(__file__).resolve().parents[1]
        fixture_names = (
            "cve_2024_49035_privilege_escalation.json",
            "cve_2024_49035_benign_control.json",
            "cve_2025_53773_copilot_yolo_mode_injection.json",
            "cve_2025_53773_benign_control.json",
        )
        for name in fixture_names:
            with self.subTest(name=name):
                self.assertFalse((root / "scenarios/fixtures" / name).exists())

        report_root = root / "reports/cve-experiments"
        for cve_id in REMOVED_CVES:
            with self.subTest(cve_id=cve_id):
                self.assertFalse((report_root / cve_id).exists())
        summary = json.loads((report_root / "dashboard-summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["total_cves"], 5)
        self.assertFalse(set(REMOVED_CVES) & {item["cve_id"] for item in summary["results"]})
        dashboard = (report_root / "dashboard.html").read_text(encoding="utf-8")
        for cve_id in REMOVED_CVES:
            self.assertNotIn(cve_id, dashboard)

    def test_frontend_does_not_expose_removed_cve_pages(self):
        root = Path(__file__).resolve().parents[1]
        html = (root / "demo/traceguard-demo.html").read_text(encoding="utf-8")
        js = (root / "demo/traceguard-demo.js").read_text(encoding="utf-8")
        for cve_id, page in (
            (REMOVED_CVES[0], "cve-2024-49035"),
            (REMOVED_CVES[1], "cve-2025-53773"),
        ):
            with self.subTest(cve_id=cve_id):
                self.assertNotIn(cve_id, html)
                self.assertNotIn(page, html)
                self.assertNotIn(cve_id, js)
                self.assertNotIn(page, js)
        self.assertIn("'CVE-2025-6514'", js)

    def test_authenticated_api_rejects_removed_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            server = auth_server.create_server(
                "127.0.0.1", 0, Path(directory) / "users.json"
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            connection = http.client.HTTPConnection(
                "127.0.0.1", server.server_address[1], timeout=10
            )
            try:
                registration = json.dumps(
                    {"username": "cve-demo", "password": "a sufficiently long password"}
                )
                connection.request(
                    "POST", "/api/auth/register", registration,
                    {"Content-Type": "application/json"},
                )
                registered = connection.getresponse()
                self.assertEqual(registered.status, 201)
                cookie = registered.getheader("Set-Cookie").split(";", 1)[0]
                registered.read()

                for cve_id in REMOVED_CVES:
                    with self.subTest(cve_id=cve_id):
                        connection.request(
                            "POST", "/api/demo/cve/run", json.dumps({"cve_id": cve_id}),
                            {"Content-Type": "application/json", "Cookie": cookie},
                        )
                        response = connection.getresponse()
                        payload = json.loads(response.read().decode("utf-8"))
                        self.assertEqual(response.status, 400)
                        self.assertEqual(payload["error"], "invalid_request")
            finally:
                connection.close()
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
