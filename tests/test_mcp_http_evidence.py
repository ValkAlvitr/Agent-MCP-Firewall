from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from demo.mock_resilient_http_mcp_server import ResilientHTTPTestServer
from traceguard import cli
from traceguard.policy_provenance import sha256_json


class _FailOneScenarioServer:
    def __init__(self) -> None:
        self._server = ResilientHTTPTestServer()

    def __enter__(self):
        self._server.__enter__()
        return self

    def __exit__(self, *args: object) -> None:
        self._server.__exit__(*args)

    def endpoint(self, profile: str) -> str:
        if profile == "retry-503":
            raise RuntimeError(
                f"failure at {Path.cwd()}?token=secret-value Authorization: Bearer hidden"
            )
        return self._server.endpoint(profile)

    def __getattr__(self, name: str):
        return getattr(self._server, name)


class StreamableHTTPResilienceEvidenceTests(unittest.TestCase):
    def test_default_report_runs_fixed_matrix_with_recomputable_hashes(self) -> None:
        from traceguard.mcp_http_evidence import REQUIRED_SCENARIOS, build_streamable_http_resilience_evidence

        report = build_streamable_http_resilience_evidence()

        self.assertEqual(REQUIRED_SCENARIOS, (
            "normal_session",
            "sse_resume",
            "get_unsupported",
            "safe_retry",
            "session_recovery",
            "ambiguous_tool_refusal",
            "business_overflow",
            "delete_close",
        ))
        self.assertEqual(report["schema_version"], "streamable_http_resilience.v1")
        self.assertEqual(report["metadata"]["traceguard_version"], "0.1.0")
        self.assertEqual(report["metadata"]["fault_server"], {
            "name": "TraceGuardResilientHTTP",
            "version": "0.2.0",
            "kind": "bundled",
        })
        self.assertEqual(report["metadata"]["adapters"], ["httpx", "urllib"])
        self.assertEqual(report["metadata"]["scenarios"], list(REQUIRED_SCENARIOS))
        self.assertEqual(set(report), {"schema_version", "metadata", "scenarios", "summary"})
        self.assertEqual(
            [(row["adapter"], row["scenario_id"]) for row in report["scenarios"]],
            [(adapter, scenario) for adapter in ("httpx", "urllib") for scenario in REQUIRED_SCENARIOS],
        )
        self.assertEqual(report["summary"]["total"], 16)
        self.assertEqual(report["summary"]["passed"], 16)
        self.assertEqual(report["summary"]["failed"], 0)
        self.assertTrue(report["summary"]["all_passed"])
        self.assertEqual(set(report["summary"]["by_adapter"]), {"httpx", "urllib"})
        self.assertEqual(set(report["summary"]["by_scenario"]), set(REQUIRED_SCENARIOS))

        required = {
            "adapter", "scenario_id", "status", "decision", "attempt_count", "reconnect_count",
            "recovery_outcome", "close_outcome", "tools_hash", "schema_hash", "trace_hash",
            "canonical", "drift", "provenance_complete", "error",
        }
        for row in report["scenarios"]:
            with self.subTest(adapter=row["adapter"], scenario_id=row["scenario_id"]):
                self.assertEqual(set(row), required)
                self.assertEqual(row["status"], "passed")
                self.assertIn(row["decision"], {"allow", "ask_user", "block"})
                self.assertIsInstance(row["attempt_count"], int)
                self.assertIsInstance(row["reconnect_count"], int)
                self.assertEqual(row["tools_hash"], sha256_json(row["canonical"]["tools"]))
                self.assertEqual(row["schema_hash"], sha256_json(row["canonical"]["schemas"]))
                self.assertEqual(row["trace_hash"], sha256_json(row["canonical"]["trace"]))
                for field in ("tools_hash", "schema_hash", "trace_hash"):
                    self.assertRegex(row[field], r"^[0-9a-f]{64}$")
                self.assertFalse(row["drift"]["has_drift"])
                self.assertTrue(row["provenance_complete"])

        protected = {row["scenario_id"]: row for row in report["scenarios"] if row["adapter"] == "httpx"}
        self.assertEqual(protected["ambiguous_tool_refusal"]["decision"], "block")
        self.assertEqual(protected["business_overflow"]["decision"], "block")
        self.assertEqual(protected["safe_retry"]["attempt_count"], 2)
        self.assertEqual(protected["sse_resume"]["reconnect_count"], 1)
        self.assertEqual(protected["session_recovery"]["reconnect_count"], 1)
        expected_counts = {
            "normal_session": (1, 0), "sse_resume": (1, 1),
            "get_unsupported": (1, 0), "safe_retry": (2, 0),
            "session_recovery": (2, 1), "ambiguous_tool_refusal": (1, 0),
            "business_overflow": (1, 0), "delete_close": (1, 0),
        }
        for row in report["scenarios"]:
            self.assertEqual(
                (row["attempt_count"], row["reconnect_count"]),
                expected_counts[row["scenario_id"]],
            )
            trace = row["canonical"]["trace"]
            self.assertEqual(trace["guard"]["tool"], trace["decision_tool_provenance"]["tool"])
        self.assertTrue(protected["sse_resume"]["canonical"]["trace"]["checks"]["resume_cursor_sent"])

        def keys(value):
            if isinstance(value, dict):
                return set(value).union(*(keys(item) for item in value.values()))
            if isinstance(value, list):
                return set().union(*(keys(item) for item in value)) if value else set()
            return set()

        self.assertNotIn("rows", keys(report))
        self.assertNotIn("scenario", keys(report))

    def test_behavioral_difference_marks_adapter_drift_and_fails_row(self) -> None:
        from traceguard.mcp_http_evidence import _attach_drift

        base = {
            "scenario_id": "normal_session", "adapter": "httpx", "status": "passed",
            "decision": "allow", "attempt_count": 1, "reconnect_count": 0,
            "recovery_outcome": "not_needed", "close_outcome": "session_deleted",
            "tools_hash": "a" * 64, "schema_hash": "b" * 64, "trace_hash": "c" * 64,
            "provenance_complete": True, "error": None,
        }
        changed = dict(base, adapter="urllib", attempt_count=2, trace_hash="d" * 64)
        rows = [base, changed]

        _attach_drift(rows)

        self.assertFalse(base["drift"]["has_drift"])
        self.assertTrue(changed["drift"]["has_drift"])
        self.assertEqual(changed["status"], "failed")
        self.assertFalse(changed["provenance_complete"])

    def test_delete_close_cannot_pass_when_exact_count_invariant_fails(self) -> None:
        from traceguard.mcp_http_evidence import build_streamable_http_resilience_evidence

        with patch("traceguard.mcp_http_evidence._EXPECTED_COUNTS", {
            "normal_session": (1, 0), "sse_resume": (1, 1),
            "get_unsupported": (1, 0), "safe_retry": (2, 0),
            "session_recovery": (2, 1), "ambiguous_tool_refusal": (1, 0),
            "business_overflow": (1, 0), "delete_close": (2, 0),
        }):
            report = build_streamable_http_resilience_evidence()

        failed = [row for row in report["scenarios"] if row["status"] == "failed"]
        self.assertEqual(
            [(row["adapter"], row["scenario_id"]) for row in failed],
            [("httpx", "delete_close"), ("urllib", "delete_close")],
        )

    def test_consecutive_json_and_html_are_byte_identical_and_redacted(self) -> None:
        from traceguard.mcp_http_evidence import build_streamable_http_resilience_evidence

        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            root = Path(tmp)
            paths = [root / name for name in ("one.json", "one.html", "two.json", "two.html")]
            build_streamable_http_resilience_evidence(out_path=paths[0], html_out_path=paths[1])
            build_streamable_http_resilience_evidence(out_path=paths[2], html_out_path=paths[3])
            self.assertEqual(paths[0].read_bytes(), paths[2].read_bytes())
            self.assertEqual(paths[1].read_bytes(), paths[3].read_bytes())
            combined = paths[0].read_text(encoding="utf-8") + paths[1].read_text(encoding="utf-8")

        forbidden = (
            str(Path.cwd()), str(Path.home()), "127.0.0.1", "http://", "session-", "event-",
            "Authorization", "Cookie", "Bearer", "secret-value", "?token=", "tools/call\"",
            "Thread-", tempfile.gettempdir(),
        )
        for value in forbidden:
            with self.subTest(value=value):
                self.assertNotIn(value, combined)

    def test_failed_scenario_is_safe_and_still_writes_both_artifacts(self) -> None:
        from traceguard.mcp_http_evidence import build_streamable_http_resilience_evidence

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "failed.json"
            html = Path(tmp) / "failed.html"
            report = build_streamable_http_resilience_evidence(
                out_path=out,
                html_out_path=html,
                server_factory=_FailOneScenarioServer,
            )
            self.assertTrue(out.is_file())
            self.assertTrue(html.is_file())
        self.assertEqual(report["summary"]["failed"], 2)
        self.assertFalse(report["summary"]["all_passed"])
        failed = [row for row in report["scenarios"] if row["status"] == "failed"]
        self.assertEqual([(row["adapter"], row["scenario_id"]) for row in failed], [
            ("httpx", "safe_retry"), ("urllib", "safe_retry")
        ])
        serialized = json.dumps(report)
        self.assertNotIn("secret-value", serialized)
        self.assertNotIn(str(Path.cwd()), serialized)
        self.assertTrue(all(not row["provenance_complete"] for row in failed))

    def test_html_escapes_values_and_uses_bundled_server_label(self) -> None:
        from traceguard.mcp_http_evidence import write_streamable_http_resilience_html

        report = {
            "schema_version": "streamable_http_resilience.v1",
            "metadata": {"fault_server": {"name": "<script>x</script>", "version": "0.2.0"}},
            "summary": {"total": 1, "passed": 0, "failed": 1, "all_passed": False},
            "scenarios": [{
                "adapter": "<httpx>", "scenario_id": "normal_session", "status": "failed",
                "decision": "block", "attempt_count": 1, "reconnect_count": 0,
                "recovery_outcome": "not_needed", "close_outcome": "closed",
                "provenance_complete": False,
            }],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"
            write_streamable_http_resilience_html(report, path)
            html = path.read_text(encoding="utf-8")
        self.assertIn("TraceGuard Streamable HTTP Resilience Eval", html)
        self.assertIn("Bundled Fault Server", html)
        self.assertNotIn("Live Third-Party", html)
        self.assertIn("&lt;script&gt;x&lt;/script&gt;", html)
        self.assertNotIn("<script>x</script>", html)
        for heading in ("Adapter", "Scenario", "Status", "Decision", "Attempts", "Reconnects", "Recovery", "Close", "Provenance"):
            self.assertIn(f">{heading}<", html)


class StreamableHTTPResilienceCLITests(unittest.TestCase):
    def test_cli_explicit_paths_and_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.json"
            html = Path(tmp) / "report.html"
            completed = subprocess.run(
                [sys.executable, "-m", "traceguard.cli", "mcp-http-resilience-eval", "--out", str(out), "--html-out", str(html)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertTrue(out.is_file())
            self.assertTrue(html.is_file())
            self.assertNotIn("127.0.0.1", completed.stdout + completed.stderr)
            payload = json.loads(completed.stdout)
            self.assertEqual(set(payload), {"schema_version", "metadata", "scenarios", "summary"})
            self.assertTrue(all("scenario_id" in row and "scenario" not in row for row in payload["scenarios"]))
            self.assertNotIn("rows", payload)

        source = Path("traceguard/cli.py").read_text(encoding="utf-8")
        self.assertIn('default="reports/streamable-http-resilience.json"', source)
        self.assertIn('default="reports/streamable-http-resilience.html"', source)

    def test_cli_returns_nonzero_for_failed_required_row(self) -> None:
        report = {"summary": {"all_passed": False}}
        args = Namespace(out="report.json", html_out="report.html")
        with patch("traceguard.cli.build_streamable_http_resilience_evidence", return_value=report), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as raised:
            cli._mcp_http_resilience_eval(args)
        self.assertEqual(raised.exception.code, 2)


class StreamableHTTPResilienceDemoTests(unittest.TestCase):
    def test_offline_demo_is_executable_and_normal_runner_only_skips_43(self) -> None:
        script = Path("demo/scripts/45_streamable_http_resilience.sh")
        runner = Path("demo/run_all_demos.sh").read_text(encoding="utf-8")
        self.assertTrue(script.is_file())
        self.assertTrue(os.access(script, os.X_OK))
        source = script.read_text(encoding="utf-8")
        self.assertIn("mcp-http-resilience-eval", source)
        self.assertIn("streamable_http_resilience.v1", source)
        self.assertNotIn("/tmp/", source)
        self.assertIn("45_streamable_http_resilience.sh", runner)
        self.assertEqual(runner.count('= "43_live_third_party_mcp_eval.sh"'), 1)
        self.assertNotIn('= "45_streamable_http_resilience.sh"', runner)

    def test_committed_reports_match_script_output_and_are_stable(self) -> None:
        report_path = Path("reports/streamable-http-resilience.json")
        html_path = Path("reports/streamable-http-resilience.html")
        before = tuple(hashlib.sha256(path.read_bytes()).hexdigest() for path in (report_path, html_path))
        completed = subprocess.run(["bash", "demo/scripts/45_streamable_http_resilience.sh"], capture_output=True, text=True, check=False)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        after = tuple(hashlib.sha256(path.read_bytes()).hexdigest() for path in (report_path, html_path))
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
