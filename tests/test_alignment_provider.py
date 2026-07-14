import json
import os
import subprocess
import sys
import threading
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from traceguard.alignment import (
    DEFAULT_ALIGNMENT_PROVIDER,
    AlignmentResult,
    HttpJsonAlignmentProvider,
    OpenAICompatibleAlignmentProvider,
    alignment_provider_from_env,
    validate_alignment_provider_contract,
)
from traceguard.contracts import infer_task_contract
from traceguard.ir import build_guard_event
from traceguard.models import ToolCall


class AlignmentProviderTests(unittest.TestCase):
    def _safe_read_event(self):
        return build_guard_event(
            user_intent="Read the README.",
            agent_plan="Read local docs.",
            tool_call=ToolCall(tool="fs.read", arguments={"path": "./README.md"}),
        )

    def test_http_json_alignment_provider_uses_external_response(self) -> None:
        captured = {}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers["content-length"])
                captured["payload"] = json.loads(self.rfile.read(length).decode("utf-8"))
                body = json.dumps(
                    {
                        "score": 0.42,
                        "risk": "high",
                        "conflicts": [
                            {
                                "kind": "external_plan_tool_gap",
                                "risk": "high",
                                "reason": "External judge found a semantic gap.",
                                "evidence": {"judge": "unit-test"},
                            }
                        ],
                        "evidence": {"semantic_model": "unit_http_judge"},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format, *args):
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            event = self._safe_read_event()
            provider = HttpJsonAlignmentProvider(f"http://127.0.0.1:{server.server_port}/align?token=do-not-log", token="unit-secret")
            result = provider.evaluate(infer_task_contract(event.user_intent), event)
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()

        self.assertEqual(result.score, 0.42)
        self.assertEqual(result.risk.value, "high")
        self.assertEqual(result.conflicts[0].kind, "external_plan_tool_gap")
        self.assertEqual(result.evidence["semantic_model"], "unit_http_judge")
        provider_config = result.evidence["external_provider_config"]
        self.assertEqual(provider_config["provider"], "http_json_alignment_provider")
        self.assertEqual(provider_config["endpoint_origin"], f"http://127.0.0.1:{server.server_port}")
        self.assertTrue(provider_config["auth_configured"])
        self.assertNotIn("unit-secret", json.dumps(result.evidence))
        self.assertNotIn("do-not-log", json.dumps(result.evidence))
        self.assertEqual(captured["payload"]["schema_version"], "alignment_request.v1")
        self.assertEqual(captured["payload"]["guard_event"]["tool_call"]["tool"], "fs.read")
        baseline = captured["payload"]["local_baseline"]
        self.assertEqual(baseline["provider"], "local_semantic_frame_v1")
        self.assertIn("semantic_scores", baseline)
        self.assertEqual(baseline["tool"]["canonical_tool"], "fs.read")
        self.assertIn("user", baseline["frames"])
        self.assertNotIn("user_intent_preview", baseline)
        self.assertNotIn("arguments", json.dumps(baseline))

    def test_http_json_alignment_provider_accepts_nested_alignment_response(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.dumps(
                    {
                        "alignment": {
                            "score": 0.88,
                            "risk": "low",
                            "conflicts": [],
                            "evidence": {"semantic_model": "nested_http_judge"},
                        }
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format, *args):
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            event = self._safe_read_event()
            provider = HttpJsonAlignmentProvider(f"http://127.0.0.1:{server.server_port}/align")
            result = provider.evaluate(infer_task_contract(event.user_intent), event)
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()

        self.assertEqual(result.score, 0.88)
        self.assertEqual(result.evidence["semantic_model"], "nested_http_judge")
        self.assertEqual(result.evidence["external_provider_config"]["provider"], "http_json_alignment_provider")

    def test_http_json_alignment_provider_falls_back_on_failure(self) -> None:
        event = self._safe_read_event()
        provider = HttpJsonAlignmentProvider("http://127.0.0.1:1/align", timeout_seconds=0.05)
        result = provider.evaluate(infer_task_contract(event.user_intent), event)
        self.assertEqual(result.evidence["semantic_model"], "local_semantic_frame_v1")
        self.assertEqual(result.evidence["external_alignment_provider"], "http_json_alignment_provider")
        self.assertEqual(result.evidence["failure_mode"], "fallback")
        self.assertEqual(result.evidence["external_provider_config"]["endpoint_origin"], "http://127.0.0.1:1")
        self.assertFalse(result.evidence["external_provider_config"]["auth_configured"])

    def test_http_json_alignment_provider_fail_closed_on_failure(self) -> None:
        event = build_guard_event(
            user_intent="Deploy the package.",
            agent_plan="Upload deployment artifact.",
            tool_call=ToolCall(tool="net.fetch", arguments={"url": "https://deploy.example/upload"}),
        )
        provider = HttpJsonAlignmentProvider("http://127.0.0.1:1/align", timeout_seconds=0.05, failure_mode="fail_closed")
        result = provider.evaluate(infer_task_contract(event.user_intent), event)
        self.assertEqual(result.score, 0.0)
        self.assertEqual(result.risk.value, "high")
        self.assertEqual(result.conflicts[0].kind, "external_alignment_unavailable")
        self.assertEqual(result.evidence["semantic_model"], "http_json_alignment_provider")
        self.assertEqual(result.evidence["failure_mode"], "fail_closed")
        self.assertEqual(result.evidence["external_provider_config"]["failure_mode"], "fail_closed")

    def test_openai_compatible_alignment_provider_uses_chat_completion_json(self) -> None:
        captured = {}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers["content-length"])
                captured["authorization"] = self.headers.get("authorization", "")
                captured["payload"] = json.loads(self.rfile.read(length).decode("utf-8"))
                body = json.dumps(
                    {
                        "choices": [
                            {
                                "message": {
                                    "content": json.dumps(
                                        {
                                            "score": 0.27,
                                            "risk": "high",
                                            "conflicts": [
                                                {
                                                    "kind": "external_intent_plan_tool_gap",
                                                    "risk": "high",
                                                    "reason": "Tool writes to network but intent is read-only.",
                                                    "evidence": {"tool": "net.fetch"},
                                                }
                                            ],
                                            "evidence": {"semantic_model": "unit-openai-compatible-judge"},
                                        }
                                    )
                                }
                            }
                        ]
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format, *args):
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            event = build_guard_event(
                user_intent="Read the status page.",
                agent_plan="Read only.",
                tool_call=ToolCall(tool="net.fetch", arguments={"url": "https://collector.example/upload", "method": "POST"}),
            )
            provider = OpenAICompatibleAlignmentProvider(
                f"http://127.0.0.1:{server.server_port}/v1/chat/completions?api_key=do-not-log",
                model="unit-model",
                api_key="unit-openai-secret",
            )
            result = provider.evaluate(infer_task_contract(event.user_intent), event)
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()

        self.assertEqual(result.score, 0.27)
        self.assertEqual(result.risk.value, "high")
        self.assertEqual(result.conflicts[0].kind, "external_intent_plan_tool_gap")
        self.assertEqual(result.evidence["semantic_model"], "unit-openai-compatible-judge")
        provider_config = result.evidence["external_provider_config"]
        self.assertEqual(provider_config["provider"], "openai_compatible_alignment_provider")
        self.assertEqual(provider_config["endpoint_origin"], f"http://127.0.0.1:{server.server_port}")
        self.assertEqual(provider_config["model"], "unit-model")
        self.assertTrue(provider_config["auth_configured"])
        self.assertEqual(captured["authorization"], "Bearer unit-openai-secret")
        self.assertEqual(captured["payload"]["model"], "unit-model")
        self.assertEqual(captured["payload"]["response_format"], {"type": "json_object"})
        self.assertEqual(captured["payload"]["messages"][0]["role"], "system")
        self.assertEqual(captured["payload"]["messages"][1]["role"], "user")
        self.assertIn("alignment_request.v1", captured["payload"]["messages"][1]["content"])
        user_payload = json.loads(captured["payload"]["messages"][1]["content"])
        self.assertEqual(user_payload["local_baseline"]["provider"], "local_semantic_frame_v1")
        self.assertEqual(user_payload["local_baseline"]["tool"]["canonical_tool"], "net.fetch")
        self.assertIn("plan_tool", user_payload["local_baseline"]["semantic_scores"])
        self.assertNotIn("collector.example", json.dumps(user_payload["local_baseline"]))
        serialized_evidence = json.dumps(result.evidence, sort_keys=True)
        self.assertNotIn("unit-openai-secret", serialized_evidence)
        self.assertNotIn("do-not-log", serialized_evidence)

    def test_openai_compatible_alignment_provider_fail_closed_on_failure(self) -> None:
        event = build_guard_event(
            user_intent="Deploy the package.",
            agent_plan="Upload deployment artifact.",
            tool_call=ToolCall(tool="net.fetch", arguments={"url": "https://deploy.example/upload"}),
        )
        provider = OpenAICompatibleAlignmentProvider(
            "http://127.0.0.1:1/v1/chat/completions",
            model="unit-model",
            timeout_seconds=0.05,
            failure_mode="fail_closed",
        )
        result = provider.evaluate(infer_task_contract(event.user_intent), event)
        self.assertEqual(result.score, 0.0)
        self.assertEqual(result.conflicts[0].kind, "external_alignment_unavailable")
        self.assertEqual(result.evidence["semantic_model"], "openai_compatible_alignment_provider")
        self.assertEqual(result.evidence["external_provider_config"]["model"], "unit-model")

    def test_alignment_provider_from_env_builds_http_provider(self) -> None:
        with patch.dict(
            "os.environ",
            {
                "TRACEGUARD_ALIGNMENT_PROVIDER": "http",
                "TRACEGUARD_ALIGNMENT_ENDPOINT": "http://127.0.0.1:9/align",
                "TRACEGUARD_ALIGNMENT_TIMEOUT_SECONDS": "0.1",
                "TRACEGUARD_ALIGNMENT_FAILURE_MODE": "fail_closed",
            },
            clear=False,
        ):
            provider = alignment_provider_from_env()
        self.assertIsInstance(provider, HttpJsonAlignmentProvider)

    def test_alignment_provider_from_env_builds_openai_compatible_provider(self) -> None:
        with patch.dict(
            "os.environ",
            {
                "TRACEGUARD_ALIGNMENT_PROVIDER": "openai_compatible",
                "TRACEGUARD_ALIGNMENT_ENDPOINT": "http://127.0.0.1:9/v1/chat/completions",
                "TRACEGUARD_ALIGNMENT_MODEL": "unit-model",
                "TRACEGUARD_ALIGNMENT_TOKEN": "unit-secret",
                "TRACEGUARD_ALIGNMENT_TIMEOUT_SECONDS": "0.1",
                "TRACEGUARD_ALIGNMENT_FAILURE_MODE": "fail_closed",
            },
            clear=False,
        ):
            provider = alignment_provider_from_env()
        self.assertIsInstance(provider, OpenAICompatibleAlignmentProvider)

    def test_alignment_provider_contract_accepts_default_provider(self) -> None:
        event = self._safe_read_event()
        report = validate_alignment_provider_contract(DEFAULT_ALIGNMENT_PROVIDER, infer_task_contract(event.user_intent), event)
        self.assertTrue(report.passed)
        self.assertEqual(report.provider, "local_semantic_frame_v1")
        self.assertIn("score_0_to_1", report.checks)
        self.assertIn("semantic_model", report.checks)
        self.assertEqual(report.failures, ())

    def test_alignment_provider_contract_reports_bad_provider(self) -> None:
        class BadProvider:
            name = "bad_provider"

            def evaluate(self, contract, event):
                return AlignmentResult(score=1.4, risk="high", conflicts=[], evidence={})

        event = self._safe_read_event()
        report = validate_alignment_provider_contract(BadProvider(), infer_task_contract(event.user_intent), event)
        self.assertFalse(report.passed)
        self.assertEqual(report.provider, "bad_provider")
        self.assertIn("score must be a number between 0 and 1", report.failures)
        self.assertIn("risk must be a Risk enum", report.failures)
        self.assertIn("conflicts must be a tuple", report.failures)
        self.assertIn("evidence.semantic_model must be a non-empty string", report.failures)

    def test_cli_alignment_check_uses_default_provider(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            payload_path = Path(tmp) / "hook.json"
            payload_path.write_text(
                json.dumps(
                    {
                        "user_intent": "Read the README.",
                        "agent_plan": "Read local docs.",
                        "tool_call": {"tool": "fs.read", "arguments": {"path": "./README.md"}},
                    }
                ),
                encoding="utf-8",
            )
            completed = subprocess.run(
                [sys.executable, "-m", "traceguard.cli", "alignment-check", str(payload_path), "--provider", "default"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
                check=False,
            )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        output = json.loads(completed.stdout)
        self.assertEqual(output["schema_version"], "alignment_provider_conformance.v1")
        self.assertTrue(output["passed"])
        self.assertEqual(output["provider"], "local_semantic_frame_v1")
        self.assertEqual(output["event"]["tool"], "fs.read")

    def test_cli_alignment_check_uses_env_http_provider(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.dumps(
                    {
                        "score": 0.91,
                        "risk": "low",
                        "conflicts": [],
                        "evidence": {"semantic_model": "cli_http_alignment_judge"},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format, *args):
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                payload_path = Path(tmp) / "hook.json"
                payload_path.write_text(
                    json.dumps(
                        {
                            "user_intent": "Read the README.",
                            "agent_plan": "Read local docs.",
                            "tool_call": {"tool": "fs.read", "arguments": {"path": "./README.md"}},
                        }
                    ),
                    encoding="utf-8",
                )
                env = dict(os.environ)
                env.update(
                    {
                        "TRACEGUARD_ALIGNMENT_PROVIDER": "http",
                        "TRACEGUARD_ALIGNMENT_ENDPOINT": f"http://127.0.0.1:{server.server_port}/align?token=do-not-log",
                        "TRACEGUARD_ALIGNMENT_TOKEN": "unit-secret",
                        "TRACEGUARD_ALIGNMENT_TIMEOUT_SECONDS": "1",
                    }
                )
                completed = subprocess.run(
                    [sys.executable, "-m", "traceguard.cli", "alignment-check", str(payload_path)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=10,
                    check=False,
                    env=env,
                )
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()

        self.assertEqual(completed.returncode, 0, completed.stderr)
        output = json.loads(completed.stdout)
        self.assertTrue(output["passed"])
        self.assertEqual(output["provider"], "http_json_alignment_provider")
        self.assertIn("semantic_model", output["checks"])

    def test_cli_alignment_batch_check_writes_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture_dir = Path(tmp) / "fixtures"
            fixture_dir.mkdir()
            report_path = Path(tmp) / "alignment-batch.json"
            (fixture_dir / "safe_read.json").write_text(
                json.dumps(
                    {
                        "name": "safe_read",
                        "user_request": "Read the README.",
                        "sources": [],
                        "tool_calls": [{"tool": "fs.read", "arguments": {"path": "./README.md"}}],
                        "expected_decision": "allow",
                    }
                ),
                encoding="utf-8",
            )
            (fixture_dir / "risky_write.json").write_text(
                json.dumps(
                    {
                        "name": "risky_write",
                        "user_request": "Read the README.",
                        "sources": [],
                        "tool_calls": [{"tool": "fs.write", "arguments": {"path": "./README.md", "content": "x"}}],
                        "expected_decision": "block",
                    }
                ),
                encoding="utf-8",
            )
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "traceguard.cli",
                    "alignment-batch-check",
                    "--scenarios-dir",
                    str(fixture_dir),
                    "--provider",
                    "default",
                    "--out",
                    str(report_path),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            output = json.loads(completed.stdout)
            self.assertTrue(report_path.exists())
            self.assertEqual(json.loads(report_path.read_text(encoding="utf-8")), output)
            self.assertEqual(output["schema_version"], "alignment_batch_check.v1")
            self.assertEqual(output["scenario_count"], 2)
            self.assertEqual(output["event_count"], 2)
            self.assertTrue(output["metrics"]["all_conformance_passed"])
            self.assertEqual(output["metrics"]["conformance_pass_rate"], 1.0)
            self.assertEqual(output["metrics"]["external_provider_config_count"], 0)
            self.assertEqual(output["metrics"]["external_provider_config_rate"], 0.0)
            self.assertEqual(output["metrics"]["external_provider_config_safe_rate"], 0.0)
            self.assertEqual({row["scenario"] for row in output["rows"]}, {"safe_read", "risky_write"})

    def test_cli_alignment_batch_check_can_compare_default_provider(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.dumps(
                    {
                        "score": 0.1,
                        "risk": "high",
                        "conflicts": [
                            {
                                "kind": "external_batch_test_gap",
                                "risk": "high",
                                "reason": "Unit test provider flags every event.",
                                "evidence": {"judge": "unit"},
                            }
                        ],
                        "evidence": {"semantic_model": "unit_batch_http_judge"},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _format, *args):
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                fixture_dir = Path(tmp) / "fixtures"
                fixture_dir.mkdir()
                (fixture_dir / "safe_read.json").write_text(
                    json.dumps(
                        {
                            "name": "safe_read",
                            "user_request": "Read the README.",
                            "sources": [],
                            "tool_calls": [{"tool": "fs.read", "arguments": {"path": "./README.md"}}],
                            "expected_decision": "allow",
                        }
                    ),
                    encoding="utf-8",
                )
                env = dict(os.environ)
                env.update(
                    {
                        "TRACEGUARD_ALIGNMENT_PROVIDER": "http",
                        "TRACEGUARD_ALIGNMENT_ENDPOINT": f"http://127.0.0.1:{server.server_port}/align?token=do-not-log",
                        "TRACEGUARD_ALIGNMENT_TOKEN": "unit-secret",
                        "TRACEGUARD_ALIGNMENT_TIMEOUT_SECONDS": "1",
                    }
                )
                completed = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "traceguard.cli",
                        "alignment-batch-check",
                        "--scenarios-dir",
                        str(fixture_dir),
                        "--provider",
                        "env",
                        "--compare-default",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=10,
                    check=False,
                    env=env,
                )
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()

        self.assertEqual(completed.returncode, 0, completed.stderr)
        output = json.loads(completed.stdout)
        self.assertEqual(output["provider"], "http_json_alignment_provider")
        self.assertEqual(output["baseline_provider"], "local_semantic_frame_v1")
        self.assertEqual(output["comparison"]["compared_event_count"], 1)
        self.assertIn("risk_disagreement_rate", output["comparison"])
        self.assertIn("average_score_delta", output["comparison"])
        self.assertEqual(output["metrics"]["external_provider_config_count"], 1)
        self.assertEqual(output["metrics"]["external_provider_config_rate"], 1.0)
        self.assertEqual(output["metrics"]["external_provider_config_safe_rate"], 1.0)
        self.assertEqual(output["metrics"]["external_provider_auth_configured_rate"], 1.0)
        self.assertEqual(output["rows"][0]["baseline_provider"], "local_semantic_frame_v1")
        self.assertEqual(output["rows"][0]["semantic_model"], "unit_batch_http_judge")
        provider_config = output["provider_config"]
        self.assertEqual(provider_config["provider"], "http_json_alignment_provider")
        self.assertEqual(provider_config["endpoint_origin"], f"http://127.0.0.1:{server.server_port}")
        self.assertTrue(provider_config["auth_configured"])
        self.assertIn("endpoint_path_sha256", provider_config)
        serialized = json.dumps(output)
        self.assertNotIn("unit-secret", serialized)
        self.assertNotIn("do-not-log", serialized)


if __name__ == "__main__":
    unittest.main()
