import asyncio
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import warnings
import threading
from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
from importlib.metadata import version
from pathlib import Path
from unittest.mock import patch

from traceguard import cli
from traceguard.agent_sdk_evidence import (
    _canonicalize_trace,
    _failed_framework_row,
    _sanitize_error,
    _validate_denied_delegate_count,
    build_agent_sdk_evidence,
    build_agent_sdk_evidence_async,
)
from traceguard.policy_provenance import sha256_json
from traceguard.agent_sdk import AgentFrameworkGuard, AgentSDKContext


class AgentSDKEvidenceBuilderTests(unittest.TestCase):
    def test_trace_canonicalization_uses_typed_collision_proof_references(self) -> None:
        trace = {
            "nodes": [
                {
                    "id": "node-1",
                    "trace_id": "trace-1",
                    "timestamp": 123.45,
                    "type": "decision",
                    "key": "node-1",
                    "payload": {
                        "call_id": "123e4567-e89b-42d3-a456-426614174000",
                        "policy_sha256": "a" * 64,
                        "related_node": "node-1",
                        "literal_trace": "trace-1",
                        "timestamp": "signed-source-time",
                        "signed": {"id": "signed-id", "trace_id": "signed-trace", "type": "receipt", "timestamp": 99},
                    },
                },
                {"id": "trace-random:1", "trace_id": "trace-1", "type": "policy_provenance", "payload": {}},
            ],
            "edges": [
                {"source": "node-1", "target": "trace-random:1", "type": "sequence"},
                {"from": "trace-random:1", "to": "node-1", "type": "policy_context"},
            ],
        }

        canonical = _canonicalize_trace(trace)

        self.assertEqual(trace["nodes"][0]["id"], "node-1")
        self.assertIn("timestamp", trace["nodes"][0])
        self.assertNotEqual(canonical["nodes"][0]["id"], "node-1")
        self.assertNotEqual(canonical["nodes"][0]["trace_id"], "trace-1")
        self.assertNotEqual(canonical["nodes"][0]["id"], canonical["nodes"][1]["id"])
        self.assertNotIn("timestamp", canonical["nodes"][0])
        self.assertEqual(canonical["nodes"][0]["payload"]["related_node"], "node-1")
        self.assertEqual(canonical["nodes"][0]["payload"]["literal_trace"], "trace-1")
        self.assertEqual(canonical["nodes"][0]["payload"]["policy_sha256"], "a" * 64)
        self.assertEqual(canonical["nodes"][0]["payload"]["timestamp"], "signed-source-time")
        self.assertEqual(canonical["nodes"][0]["payload"]["call_id"], "123e4567-e89b-42d3-a456-426614174000")
        self.assertEqual(canonical["nodes"][0]["payload"]["signed"], trace["nodes"][0]["payload"]["signed"])
        self.assertEqual(canonical["edges"][0]["source"], canonical["nodes"][0]["id"])
        self.assertEqual(canonical["edges"][0]["target"], canonical["nodes"][1]["id"])
        self.assertEqual(canonical["edges"][1]["from"], canonical["nodes"][1]["id"])
        self.assertEqual(canonical["edges"][1]["to"], canonical["nodes"][0]["id"])

        distinct = json.loads(json.dumps(trace))
        distinct["nodes"][0]["payload"]["literal_trace"] = "different security evidence"
        self.assertNotEqual(sha256_json(canonical), sha256_json(_canonicalize_trace(distinct)))
        distinct_uuid = json.loads(json.dumps(trace))
        distinct_uuid["nodes"][0]["payload"]["call_id"] = "123e4567-e89b-42d3-a456-426614174001"
        self.assertNotEqual(sha256_json(canonical), sha256_json(_canonicalize_trace(distinct_uuid)))

    def test_error_sanitizer_redacts_headers_assignments_and_queries(self) -> None:
        examples = [
            "Authorization: Bearer abc.DEF-123",
            "password='hunter2' TOKEN=UpperSecret api_key: \"quoted-key\"",
            "ApiKey: unquoted ACCESS_KEY=AKIA123 secret: value",
            "https://example.test/run?token=query-secret&safe=value",
            "Authorization: Basic dXNlcjpwYXNz\nAuthorization: ApiKey api-key-value",
            "client_secret='client-value' access_token: access-value refresh_token=refresh-value custom_token: custom-value signing_secret=sign-value",
        ]
        sanitized = "\n".join(_sanitize_error(value) for value in examples)
        for secret in ("abc.DEF-123", "hunter2", "UpperSecret", "quoted-key", "unquoted", "AKIA123", "value", "query-secret", "dXNlcjpwYXNz", "api-key-value", "client-value", "access-value", "refresh-value", "custom-value", "sign-value"):
            self.assertNotIn(secret, sanitized)
        self.assertIn("Authorization", sanitized)

    def test_failed_row_survives_version_metadata_errors(self) -> None:
        with patch("traceguard.agent_sdk_evidence._metadata_version", side_effect=RuntimeError("version secret=hidden")):
            row = _failed_framework_row("langchain", ImportError("missing SDK"))
        self.assertEqual(row["status"], "failed")
        self.assertTrue(all(value.startswith("unavailable:RuntimeError") for value in row["package_versions"].values()))

    def test_success_runner_treats_missing_version_as_compatibility_failure(self) -> None:
        with patch("traceguard.agent_sdk_evidence._metadata_version", side_effect=RuntimeError("metadata missing")):
            report = build_agent_sdk_evidence()
        self.assertFalse(report["summary"]["all_passed"])
        self.assertEqual(report["summary"]["failed_count"], 3)
        self.assertTrue(all(row["status"] == "failed" for row in report["frameworks"]))

    def test_denied_delegate_counter_forces_failed_modes(self) -> None:
        outcomes, reason = _validate_denied_delegate_count({"sync": "passed", "async": "passed"}, 1, "block")
        self.assertEqual(outcomes, {"sync": "failed", "async": "failed"})
        self.assertIn("executed 1", reason)

    def test_sdk_import_failure_writes_all_failed_rows(self) -> None:
        real_import = __import__

        def fail_sdk_import(name: str, *args: object, **kwargs: object):
            if name.startswith(("langchain_core", "langgraph", "autogen_core", "crewai")):
                raise ImportError(f"unavailable SDK: {name}")
            return real_import(name, *args, **kwargs)

        with tempfile.TemporaryDirectory() as tmp, patch("builtins.__import__", side_effect=fail_sdk_import):
            out = Path(tmp) / "failed.json"
            html = Path(tmp) / "failed.html"
            report = build_agent_sdk_evidence(out_path=str(out), html_out_path=str(html))
        self.assertEqual(report["summary"]["failed_count"], 3)
        self.assertTrue(all(row["error"]["type"] == "ImportError" for row in report["frameworks"]))

    def test_builder_runs_native_sdks_and_writes_json_and_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "agent-framework-integration.json"
            html_path = Path(tmp) / "agent-framework-integration.html"

            report = build_agent_sdk_evidence(
                policy_path="policies/default.yaml",
                out_path=str(out_path),
                html_out_path=str(html_path),
            )

            self.assertEqual(json.loads(out_path.read_text(encoding="utf-8")), report)
            self.assertEqual(report["schema_version"], "agent_framework_integration.v1")
            self.assertEqual(report["framework_count"], 3)
            self.assertEqual(
                report["summary"],
                {
                    "sdk_native_count": 3,
                    "passed_count": 3,
                    "failed_count": 0,
                    "all_passed": True,
                },
            )
            self.assertEqual([row["framework"] for row in report["frameworks"]], ["langchain", "autogen", "crewai"])

            langchain, autogen, crewai = report["frameworks"]
            self.assertEqual(
                langchain["actual_call_ids"],
                [
                    "lc-allow-sync", "lc-block-sync", "lc-ask-sync",
                    "lc-allow-async", "lc-block-async", "lc-ask-async",
                ],
            )
            self.assertEqual(
                autogen["actual_call_ids"],
                ["ag-allow-async", "ag-block-async", "ag-ask-async"],
            )
            self.assertEqual(
                langchain["package_versions"],
                {"langchain": version("langchain"), "langgraph": version("langgraph")},
            )
            self.assertEqual(
                autogen["package_versions"],
                {
                    "autogen-core": version("autogen-core"),
                    "autogen-agentchat": version("autogen-agentchat"),
                },
            )
            self.assertEqual(crewai["package_versions"], {"crewai": version("crewai")})
            correlation_nodes = [
                node for node in crewai["canonical_trace"]["nodes"]
                if node.get("type") == "cross_process_correlation"
            ]
            self.assertEqual(len(correlation_nodes), 1)
            for row in report["frameworks"]:
                with self.subTest(framework=row["framework"]):
                    self.assertEqual(row["integration_mode"], "sdk_native")
                    self.assertEqual(row["allow_semantics"]["decision"], "allow")
                    self.assertTrue(all(value == "passed" for value in row["allow_semantics"]["outcomes"].values()))
                    self.assertEqual(row["block_semantics"]["decision"], "block")
                    self.assertEqual(row["ask_semantics"]["decision"], "ask_user")
                    self.assertEqual(row["blocked_delegate_execution_count"], 0)
                    self.assertEqual(row["ask_delegate_execution_count"], 0)
                    self.assertGreater(row["delegate_execution_count"], 0)
                    self.assertEqual(len(row["trace_sha256"]), 64)
                    self.assertEqual(row["trace_hash_scope"], "canonical_trace")
                    self.assertEqual(row["trace_sha256"], sha256_json(row["canonical_trace"]))
                    self.assertTrue(row["actual_call_ids"])
                    runtime_nodes = [
                        node for node in row["canonical_trace"]["nodes"]
                        if node.get("type") == "config_provenance"
                    ]
                    self.assertTrue(runtime_nodes)
                    self.assertTrue(runtime_nodes[0]["payload"]["framework_version"])
                    self.assertIn(runtime_nodes[0]["payload"]["call_id"], row["actual_call_ids"])
                    self.assertTrue(row["provenance_complete"])
                    self.assertEqual(row["status"], "passed")
                    self.assertNotIn("payload_adapter", json.dumps(row).lower())
                    self.assertNotIn("mock", json.dumps(row).lower())

            self.assertTrue(langchain["sync_support"])
            self.assertTrue(langchain["async_support"])
            self.assertEqual(langchain["sync_outcome"], "passed")
            self.assertEqual(langchain["async_outcome"], "passed")
            self.assertFalse(autogen["sync_support"])
            self.assertTrue(autogen["async_support"])
            self.assertEqual(autogen["sync_outcome"], "not_supported")
            self.assertEqual(autogen["async_outcome"], "passed")

            html = html_path.read_text(encoding="utf-8")
            self.assertIn("SDK-Native Agent Framework Integration", html)
            for heading in ("Framework", "Integration Mode", "Version", "Decision", "Execution", "Provenance"):
                self.assertIn(f">{heading}<", html)
            self.assertEqual(html.count(">sdk_native<"), 3)
            for call_id in ("lc-allow-sync", "lc-block-sync", "ag-allow-async", "ag-block-async"):
                self.assertIn(call_id, html)
            self.assertIn("langchain==", html)
            self.assertIn("autogen-core==", html)
            self.assertIn("canonical_trace", html)
            self.assertNotIn("payload_adapter", html.lower())
            self.assertNotIn("mock", html.lower())

    def test_consecutive_runs_are_byte_identical(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first_json = root / "first.json"
            first_html = root / "first.html"
            second_json = root / "second.json"
            second_html = root / "second.html"

            first = build_agent_sdk_evidence(
                policy_path="policies/default.yaml",
                out_path=str(first_json),
                html_out_path=str(first_html),
            )
            second = build_agent_sdk_evidence(
                policy_path="policies/default.yaml",
                out_path=str(second_json),
                html_out_path=str(second_html),
            )

            self.assertEqual(first_json.read_bytes(), second_json.read_bytes())
            self.assertEqual(first_html.read_bytes(), second_html.read_bytes())
            self.assertEqual(
                [row["trace_sha256"] for row in first["frameworks"]],
                [row["trace_sha256"] for row in second["frameworks"]],
            )

    def test_html_escapes_report_values(self) -> None:
        from traceguard.agent_sdk_evidence import write_agent_sdk_evidence_html

        report = {
            "framework_count": 1,
            "summary": {"passed_count": 0, "failed_count": 1, "all_passed": False},
            "frameworks": [
                {
                    "framework": "<script>alert(1)</script>",
                    "package_versions": {"sdk": "1<&"},
                    "status": "failed",
                    "allow_semantics": {"decision": "<allow>"},
                    "delegate_execution_count": 0,
                    "blocked_delegate_execution_count": 0,
                    "provenance_complete": False,
                }
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.html"
            write_agent_sdk_evidence_html(report, path)
            html = path.read_text(encoding="utf-8")

        self.assertNotIn("<script>alert", html)
        self.assertIn("&lt;script&gt;alert", html)
        self.assertIn("1&lt;&amp;", html)


class AgentSDKEvidenceCLITests(unittest.TestCase):
    def test_cli_writes_paths_to_stderr_and_json_to_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "report.json"
            html_path = Path(tmp) / "report.html"
            args = Namespace(
                policy="policies/default.yaml",
                out=str(out_path),
                html_out=str(html_path),
            )
            stdout = io.StringIO()
            stderr = io.StringIO()

            with redirect_stdout(stdout), redirect_stderr(stderr):
                cli._agent_sdk_eval(args)

            report = json.loads(stdout.getvalue())
            self.assertTrue(report["summary"]["all_passed"])
            self.assertIn(str(out_path), stderr.getvalue())
            self.assertIn(str(html_path), stderr.getvalue())

    def test_consecutive_cli_runs_emit_identical_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outputs: list[tuple[bytes, bytes, str]] = []
            for index in range(2):
                out_path = root / f"report-{index}.json"
                html_path = root / f"report-{index}.html"
                args = Namespace(
                    policy="policies/default.yaml",
                    out=str(out_path),
                    html_out=str(html_path),
                )
                stdout = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                    cli._agent_sdk_eval(args)
                outputs.append((out_path.read_bytes(), html_path.read_bytes(), stdout.getvalue()))

            self.assertEqual(outputs[0], outputs[1])

    def test_builder_isolates_runner_failures_and_sanitizes_rows(self) -> None:
        secret = "sdk-secret-value"
        error = RuntimeError(f"{Path.cwd()}/private/config.yaml?token={secret}")
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "failed.json"
            html_path = Path(tmp) / "failed.html"
            with patch("traceguard.agent_sdk_evidence._run_langchain_langgraph", side_effect=error), patch(
                "traceguard.agent_sdk_evidence._run_autogen", side_effect=error
            ), patch(
                "traceguard.agent_sdk_evidence._run_crewai", side_effect=error
            ):
                report = build_agent_sdk_evidence(
                    out_path=str(out_path),
                    html_out_path=str(html_path),
                )

            self.assertFalse(report["summary"]["all_passed"])
            self.assertEqual(report["summary"]["failed_count"], 3)
            self.assertTrue(out_path.is_file())
            self.assertTrue(html_path.is_file())
            for row in report["frameworks"]:
                self.assertEqual(row["status"], "failed")
                self.assertEqual(row["async_outcome"], "failed")
                if row["sync_support"]:
                    self.assertEqual(row["sync_outcome"], "failed")
                self.assertEqual(row["error"]["stage"], "sdk_execution")
                serialized = json.dumps(row)
                self.assertNotIn(secret, serialized)
                self.assertNotIn(str(Path.cwd()), serialized)
            html = html_path.read_text(encoding="utf-8")
            self.assertNotIn(secret, html)
            self.assertNotIn(str(Path.cwd()), html)

    def test_success_html_has_empty_error_cells(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html_path = Path(tmp) / "success.html"
            build_agent_sdk_evidence(html_out_path=str(html_path))
            html = html_path.read_text(encoding="utf-8")
        self.assertNotIn("<td>: : </td>", html)

    def test_missing_policy_cli_writes_failed_reports_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            root = Path(tmp)
            out_path = root / "failed.json"
            html_path = root / "failed.html"
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "traceguard.cli",
                    "agent-sdk-eval",
                    "--policy",
                    str(root / "missing-policy.yaml"),
                    "--out",
                    str(out_path),
                    "--html-out",
                    str(html_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(completed.returncode, 2)
            self.assertTrue(out_path.is_file())
            self.assertTrue(html_path.is_file())
            report = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertFalse(report["summary"]["all_passed"])
            self.assertNotIn("Traceback", completed.stderr)
            self.assertNotIn(str(Path.cwd()), json.dumps(report))
            self.assertTrue(all(row["error"]["stage"] == "sdk_execution" for row in report["frameworks"]))

    def test_unexpected_cli_error_is_one_sanitized_line(self) -> None:
        secret = "top-level-secret"
        args = Namespace(policy="policy", out="out.json", html_out="out.html")
        stderr = io.StringIO()
        with patch(
            "traceguard.cli.build_agent_sdk_evidence",
            side_effect=RuntimeError(f"{Path.cwd()}/private?token={secret}"),
        ), redirect_stderr(stderr), self.assertRaises(SystemExit) as raised:
            cli._agent_sdk_eval(args)

        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(len(stderr.getvalue().splitlines()), 1)
        self.assertNotIn("Traceback", stderr.getvalue())
        self.assertNotIn(secret, stderr.getvalue())
        self.assertNotIn(str(Path.cwd()), stderr.getvalue())


class AgentSDKEvidenceDemoTests(unittest.TestCase):
    def test_offline_demo_is_executable_and_in_normal_runner(self) -> None:
        script = Path("demo/scripts/44_native_agent_sdk_hooks.sh")
        runner = Path("demo/run_all_demos.sh").read_text(encoding="utf-8")

        self.assertTrue(script.is_file())
        self.assertTrue(os.access(script, os.X_OK))
        self.assertIn("agent-sdk-eval", script.read_text(encoding="utf-8"))
        self.assertIn("reports/agent-framework-integration.json", script.read_text(encoding="utf-8"))
        self.assertIn("44_native_agent_sdk_hooks.sh", runner)
        self.assertNotRegex(runner, r'44_native_agent_sdk_hooks\.sh[" ]+\]\s*\n\s*then\s*\n\s*echo "SKIP')
        self.assertNotIn("/tmp/traceguard-agent-sdk-eval", script.read_text(encoding="utf-8"))


class AgentSDKEvidenceAsyncTests(unittest.IsolatedAsyncioTestCase):
    async def test_build_does_not_patch_global_uuid_sources(self) -> None:
        import traceguard.ir as ir_module
        import traceguard.models as models_module

        model_uuid4 = models_module.uuid4
        ir_uuid4 = ir_module.uuid4
        unrelated_ids: list[str] = []

        def unrelated_evaluation() -> None:
            result = AgentFrameworkGuard().evaluate(
                "langchain",
                "fs.read",
                {"path": "README.md"},
                AgentSDKContext(
                    user_intent="Read README.",
                    framework_version="langchain==1.3.13;langgraph==1.2.9",
                    agent_id="unrelated-agent",
                    run_id="unrelated-run",
                    call_id="unrelated-call",
                ),
            )
            unrelated_ids.append(result.trace_id)

        await asyncio.gather(
            build_agent_sdk_evidence_async(),
            asyncio.to_thread(unrelated_evaluation),
            asyncio.to_thread(unrelated_evaluation),
        )
        self.assertIs(models_module.uuid4, model_uuid4)
        self.assertIs(ir_module.uuid4, ir_uuid4)
        self.assertEqual(len(set(unrelated_ids)), 2)

    async def test_sync_langchain_work_runs_off_event_loop(self) -> None:
        started = threading.Event()
        release = threading.Event()
        heartbeat = 0

        def blocking_sync_runner(policy_path: str):
            started.set()
            release.wait(timeout=2)
            raise RuntimeError("controlled compatibility failure")

        async def beat() -> None:
            nonlocal heartbeat
            await asyncio.to_thread(started.wait, 2)
            for _ in range(3):
                heartbeat += 1
                await asyncio.sleep(0)
            release.set()

        with patch("traceguard.agent_sdk_evidence._run_langchain_langgraph_sync", side_effect=blocking_sync_runner):
            report, _ = await asyncio.gather(build_agent_sdk_evidence_async(), beat())
        self.assertGreaterEqual(heartbeat, 3)
        self.assertEqual(report["frameworks"][0]["status"], "failed")

    async def test_async_builder_runs_inside_event_loop_and_writes_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "async.json"
            html_path = Path(tmp) / "async.html"

            report = await build_agent_sdk_evidence_async(
                out_path=str(out_path),
                html_out_path=str(html_path),
            )

            self.assertTrue(report["summary"]["all_passed"])
            self.assertTrue(out_path.is_file())
            self.assertTrue(html_path.is_file())

    async def test_sync_builder_in_event_loop_has_clean_actionable_error(self) -> None:
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with self.assertRaisesRegex(RuntimeError, "build_agent_sdk_evidence_async"):
                build_agent_sdk_evidence()

        self.assertFalse(any(issubclass(item.category, RuntimeWarning) for item in caught))


if __name__ == "__main__":
    unittest.main()
