from __future__ import annotations

import base64
import gc
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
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


class _LeakOneOwnedThreadServer:
    def __init__(self) -> None:
        self._server = ResilientHTTPTestServer()
        self.release_leak = threading.Event()
        self.leaked_thread = threading.Thread(
            target=self.release_leak.wait,
            name="traceguard-mcp-http-fake-cleanup",
        )

    def __enter__(self):
        self._server.__enter__()
        self.leaked_thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._server.__exit__(*args)

    def __getattr__(self, name: str):
        return getattr(self._server, name)

    def _owned_threads_snapshot(self):
        return (*self._server._owned_threads_snapshot(), self.leaked_thread)


class _ConcurrentUnrelatedThreadServer:
    def __init__(self) -> None:
        self._server = ResilientHTTPTestServer()
        self.release_unrelated = threading.Event()
        self.unrelated_thread = threading.Thread(
            target=self.release_unrelated.wait,
            name="traceguard-mcp-http-unrelated-concurrent",
        )

    def __enter__(self):
        self._server.__enter__()
        self.unrelated_thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._server.__exit__(*args)

    def __getattr__(self, name: str):
        return getattr(self._server, name)

    def _owned_threads_snapshot(self):
        return self._server._owned_threads_snapshot()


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
            "behavior_hash", "envelope_hash", "policy_decision", "transport_control",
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
                self.assertEqual(row["behavior_hash"], sha256_json(row["canonical"]["behavior"]))
                self.assertEqual(row["envelope_hash"], sha256_json(row["canonical"]))
                for field in ("tools_hash", "schema_hash", "trace_hash", "behavior_hash", "envelope_hash"):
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
            advertised = {tool["name"]: tool for tool in row["canonical"]["tools"]}
            decision_tool = trace["guard"]["tool"]
            self.assertIn(decision_tool, advertised)
            linked = trace["decision_tool_provenance"]
            self.assertEqual(linked["input_schema_sha256"], sha256_json(advertised[decision_tool]["inputSchema"]))
            self.assertEqual(linked["server_info"], {"name": "resilient-http", "version": "0.2.0"})
            self.assertEqual(linked["call_decision_trace"]["tool"], decision_tool)
            self.assertEqual(linked["call_decision_trace"]["policy_decision"], row["policy_decision"])
        self.assertTrue(protected["sse_resume"]["canonical"]["trace"]["checks"]["resume_cursor_sent"])

        def keys(value):
            if isinstance(value, dict):
                return set(value).union(*(keys(item) for item in value.values()))
            if isinstance(value, list):
                return set().union(*(keys(item) for item in value)) if value else set()
            return set()

        self.assertNotIn("rows", keys(report))
        self.assertNotIn("scenario", keys(report))

    def test_envelope_detects_relabelled_adapter_status_and_error(self) -> None:
        from traceguard.mcp_http_evidence import _envelope_matches, build_streamable_http_resilience_evidence

        report = build_streamable_http_resilience_evidence()
        original = report["scenarios"][0]
        self.assertTrue(_envelope_matches(original))
        for field, value in (
            ("adapter", "urllib"),
            ("status", "failed"),
            ("error", {"stage": "tampered", "type": "Tampered"}),
        ):
            with self.subTest(field=field):
                changed = json.loads(json.dumps(original))
                changed[field] = value
                self.assertFalse(_envelope_matches(changed))

    def test_behavior_hash_is_adapter_independent_and_drives_drift(self) -> None:
        from traceguard.mcp_http_evidence import build_streamable_http_resilience_evidence

        report = build_streamable_http_resilience_evidence()
        pairs = {}
        for row in report["scenarios"]:
            pairs.setdefault(row["scenario_id"], []).append(row)
        for scenario_id, pair in pairs.items():
            with self.subTest(scenario_id=scenario_id):
                self.assertEqual(pair[0]["behavior_hash"], pair[1]["behavior_hash"])
                self.assertFalse(pair[0]["drift"]["has_drift"])
                self.assertFalse(pair[1]["drift"]["has_drift"])

    def test_behavioral_difference_marks_adapter_drift_and_fails_row(self) -> None:
        from traceguard.mcp_http_evidence import _attach_drift, build_streamable_http_resilience_evidence

        report = build_streamable_http_resilience_evidence()
        rows = [
            json.loads(json.dumps(row))
            for row in report["scenarios"]
            if row["scenario_id"] == "normal_session"
        ]
        base, changed = rows
        changed["canonical"]["behavior"]["attempt_count"] = 2
        changed["behavior_hash"] = sha256_json(changed["canonical"]["behavior"])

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
            "Thread-", "workspace", tempfile.gettempdir(),
        )
        for value in forbidden:
            with self.subTest(value=value):
                self.assertNotIn(value, combined)

    def test_build_returns_with_no_http_evidence_threads(self) -> None:
        from traceguard.mcp_http_evidence import build_streamable_http_resilience_evidence

        build_streamable_http_resilience_evidence()
        names = [thread.name for thread in threading.enumerate()]
        self.assertFalse(any(name.startswith("traceguard-mcp-http") for name in names), names)
        self.assertFalse(any("process_request_thread" in name.lower() for name in names), names)

    def test_backend_and_fault_server_owned_thread_storage_is_bounded(self) -> None:
        from traceguard.mcp_http import StreamableHTTPBackend
        from traceguard.mcp_http_evidence import _initialize

        server = ResilientHTTPTestServer()
        with server:
            backend = StreamableHTTPBackend(server.endpoint("json"), adapter_name="urllib")
            _initialize(backend)
            backend.close()

        gc.collect()
        self.assertEqual(backend._owned_threads_snapshot(), ())
        self.assertEqual(server._owned_threads_snapshot(), ())
        self.assertLessEqual(len(backend._owned_threads), 1)
        self.assertLessEqual(len(server._server._owned_threads), 1)

    def test_cleanup_worker_ownership_keeps_alive_and_releases_dead_threads(self) -> None:
        from traceguard.mcp_http import StreamableHTTPBackend

        backend = StreamableHTTPBackend(
            "http://127.0.0.1:9/json",
            adapter_name="urllib",
        )
        for _index in range(200):
            worker = backend._start_cleanup_worker(
                "bounded-test",
                lambda: None,
                error_stage="bounded_test",
            )
            worker.join(timeout=1)
        del worker
        gc.collect()
        self.assertEqual(backend._owned_threads_snapshot(), ())
        self.assertLessEqual(len(backend._owned_threads), 1)

        release = threading.Event()
        alive = backend._start_cleanup_worker(
            "alive-test",
            release.wait,
            error_stage="alive_test",
        )
        self.assertIn(alive, backend._owned_threads_snapshot())
        release.set()
        alive.join(timeout=1)
        del alive
        gc.collect()
        self.assertEqual(backend._owned_threads_snapshot(), ())
        self.assertLessEqual(len(backend._owned_threads), 1)
        backend.close()
        gc.collect()
        self.assertEqual(backend._owned_threads_snapshot(), ())
        self.assertLessEqual(len(backend._owned_threads), 1)

    def test_preexisting_http_named_thread_is_not_attributed_to_build(self) -> None:
        from traceguard.mcp_http_evidence import build_streamable_http_resilience_evidence

        release = threading.Event()
        unrelated = threading.Thread(
            target=release.wait,
            name="traceguard-mcp-http-unrelated",
        )
        unrelated.start()
        try:
            report = build_streamable_http_resilience_evidence()
        finally:
            release.set()
            unrelated.join(timeout=1)

        self.assertTrue(report["summary"]["all_passed"])
        self.assertEqual(report["summary"]["passed"], 16)

    def test_new_owned_thread_leak_fails_every_row(self) -> None:
        from traceguard.mcp_http_evidence import build_streamable_http_resilience_evidence

        server = _LeakOneOwnedThreadServer()
        try:
            report = build_streamable_http_resilience_evidence(server_factory=lambda: server)
        finally:
            server.release_leak.set()
            server.leaked_thread.join(timeout=1)

        self.assertEqual(report["summary"]["failed"], 16)
        self.assertTrue(all(row["error"] == {
            "stage": "cleanup", "type": "BackgroundThreadLeak"
        } for row in report["scenarios"]))

    def test_concurrent_unrelated_http_named_thread_is_not_attributed_to_build(self) -> None:
        from traceguard.mcp_http_evidence import build_streamable_http_resilience_evidence

        server = _ConcurrentUnrelatedThreadServer()
        try:
            report = build_streamable_http_resilience_evidence(server_factory=lambda: server)
        finally:
            server.release_unrelated.set()
            server.unrelated_thread.join(timeout=1)

        self.assertTrue(report["summary"]["all_passed"])
        self.assertEqual(report["summary"]["passed"], 16)

    def test_nondecision_tool_provenance_tamper_fails_and_stays_envelope_bound(self) -> None:
        from traceguard.mcp_http_evidence import _envelope_matches, build_streamable_http_resilience_evidence
        from traceguard.mcp_proxy import MCPGuardProxy

        original = MCPGuardProxy.scan_tools_list

        for field, replacement in (
            ("description_sha256", "0" * 64),
            ("input_schema_sha256", "1" * 64),
        ):
            with self.subTest(field=field):
                def tampered_scan(proxy, response, **kwargs):
                    annotated, sources = original(proxy, response, **kwargs)
                    provenance = annotated["result"]["_meta"]["traceguard"]["tool_provenance"]
                    echo = next(item for item in provenance if item["tool"] == "echo")
                    echo[field] = replacement
                    return annotated, sources

                with patch.object(MCPGuardProxy, "scan_tools_list", tampered_scan):
                    report = build_streamable_http_resilience_evidence()

                self.assertFalse(report["summary"]["all_passed"])
                self.assertEqual(report["summary"]["failed"], 16)
                for row in report["scenarios"]:
                    self.assertFalse(row["provenance_complete"])
                    self.assertEqual(row["status"], "failed")
                    self.assertTrue(_envelope_matches(row))

    def test_atomic_write_failures_preserve_original_and_remove_temp_files(self) -> None:
        from traceguard import mcp_http_evidence

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "report.json"
            target.write_text("original", encoding="utf-8")
            with patch("traceguard.mcp_http_evidence.os.replace", side_effect=OSError("replace failed")):
                with self.assertRaises(OSError):
                    mcp_http_evidence._write_json({"new": True}, target)
            self.assertEqual(target.read_text(encoding="utf-8"), "original")
            self.assertEqual(list(root.glob(".report.json.*.tmp")), [])

            html = root / "report.html"
            html.write_text("original html", encoding="utf-8")
            with patch("traceguard.mcp_http_evidence._write_fsync", side_effect=OSError("write failed")):
                with self.assertRaises(OSError):
                    mcp_http_evidence.write_streamable_http_resilience_html({"scenarios": []}, html)
            self.assertEqual(html.read_text(encoding="utf-8"), "original html")
            self.assertEqual(list(root.glob(".report.html.*.tmp")), [])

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
        self.assertIn("default-src 'none'", html)
        self.assertIn("script-src 'none'", html)
        self.assertIn("base-uri 'none'", html)
        self.assertIn("form-action 'none'", html)
        self.assertRegex(html, r"style-src 'sha256-[A-Za-z0-9+/=]+'")
        css = re.search(r"<style>(.*?)</style>", html, re.DOTALL).group(1)
        expected_css_hash = base64.b64encode(hashlib.sha256(css.encode("utf-8")).digest()).decode("ascii")
        self.assertIn(f"style-src 'sha256-{expected_css_hash}'", html)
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
    def test_offline_demo_runs_45_and_skips_only_networked_demos(self) -> None:
        script = Path("demo/scripts/45_streamable_http_resilience.sh")
        runner = Path("demo/run_all_demos.sh").read_text(encoding="utf-8")
        self.assertTrue(script.is_file())
        self.assertTrue(os.access(script, os.X_OK))
        source = script.read_text(encoding="utf-8")
        self.assertIn("mcp-http-resilience-eval", source)
        self.assertIn("streamable_http_resilience.v1", source)
        self.assertNotIn("/tmp/", source)
        self.assertIn("45_streamable_http_resilience.sh", runner)
        self.assertEqual(runner.count("43_live_third_party_mcp_eval.sh"), 1)
        self.assertEqual(runner.count("46_hosted_streamable_http_mcp_eval.sh"), 1)
        self.assertNotRegex(
            runner,
            r"43_live_third_party_mcp_eval\.sh\|46_hosted_streamable_http_mcp_eval\.sh\|45_streamable_http_resilience\.sh",
        )

    def test_committed_reports_match_script_output_and_are_stable(self) -> None:
        report_path = Path("reports/streamable-http-resilience.json")
        html_path = Path("reports/streamable-http-resilience.html")
        before = tuple(hashlib.sha256(path.read_bytes()).hexdigest() for path in (report_path, html_path))
        with tempfile.TemporaryDirectory() as tmp:
            generated_json = Path(tmp) / "streamable-http-resilience.json"
            generated_html = Path(tmp) / "streamable-http-resilience.html"
            env = {
                **os.environ,
                "TRACEGUARD_MCP_HTTP_RESILIENCE_JSON_OUT": str(generated_json),
                "TRACEGUARD_MCP_HTTP_RESILIENCE_HTML_OUT": str(generated_html),
            }
            completed = subprocess.run(
                ["bash", "demo/scripts/45_streamable_http_resilience.sh"],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            first = tuple(hashlib.sha256(path.read_bytes()).hexdigest() for path in (generated_json, generated_html))
            completed = subprocess.run(
                ["bash", "demo/scripts/45_streamable_http_resilience.sh"],
                capture_output=True, text=True, check=False, env=env,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            second = tuple(hashlib.sha256(path.read_bytes()).hexdigest() for path in (generated_json, generated_html))
            self.assertEqual(first, second)
        after = tuple(hashlib.sha256(path.read_bytes()).hexdigest() for path in (report_path, html_path))
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
