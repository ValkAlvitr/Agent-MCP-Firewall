import tempfile
import threading
import unittest
from http.server import HTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen
from unittest.mock import patch

from demo import cve_api_server


class CveReportEndpointTests(unittest.TestCase):
    def test_experiment_result_returns_http_report_url(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            report_root = Path(temp_dir)

            def write_report(_cve_id, _cve_data, _attack_trace, _benign_trace, output_path):
                output_path.parent.mkdir(parents=True, exist_ok=True)
                output_path.write_text("<html>report</html>", encoding="utf-8")

            scenario_result = {
                "decision": "block", "risk": "critical", "detections": [],
                "trace": {"nodes": [{"trace_id": "trace-real-cve-run"}], "edges": []},
            }
            with patch.object(cve_api_server, "REPORT_DIR", report_root), \
                 patch.object(cve_api_server, "run_one_scenario", return_value=scenario_result), \
                 patch.object(cve_api_server, "generate_cve_experiment_report", side_effect=write_report):
                result = cve_api_server.run_cve_experiment("CVE-2025-5277")

        self.assertEqual(
            result["report_url"],
            "http://127.0.0.1:8899/cve/report/CVE-2025-5277",
        )
        self.assertEqual(result["attack_trace_id"], "trace-real-cve-run")
        self.assertEqual(result["attack_trace"]["nodes"][0]["trace_id"], "trace-real-cve-run")

    def test_report_endpoint_serves_known_cve_html_and_rejects_unknown_ids(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            report_root = Path(temp_dir)
            report_dir = report_root / "CVE-2025-5277"
            report_dir.mkdir()
            (report_dir / "CVE-2025-5277-report.html").write_text("<html>report</html>", encoding="utf-8")
            with patch.object(cve_api_server, "REPORT_DIR", report_root):
                server = HTTPServer(("127.0.0.1", 0), cve_api_server.Handler)
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                base_url = f"http://127.0.0.1:{server.server_port}"
                try:
                    with urlopen(f"{base_url}/cve/report/CVE-2025-5277") as response:
                        self.assertEqual(response.status, 200)
                        self.assertIn("text/html", response.headers["Content-Type"])
                        self.assertEqual(response.read().decode(), "<html>report</html>")
                    with self.assertRaises(HTTPError) as error:
                        urlopen(f"{base_url}/cve/report/unknown")
                    self.assertEqual(error.exception.code, 404)
                finally:
                    server.shutdown()
                    thread.join(timeout=2)
                    server.server_close()


if __name__ == "__main__":
    unittest.main()
