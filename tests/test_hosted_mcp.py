from __future__ import annotations

import copy
import hashlib
import io
import json
import tempfile
import threading
import unittest
from argparse import Namespace
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import traceguard.cli as cli
import traceguard.hosted_mcp as hosted_mcp
import traceguard.mcp_ecosystem as mcp_ecosystem
from traceguard.contracts import infer_task_contract
from traceguard.hosted_mcp import load_hosted_manifest, validate_hosted_manifest
from traceguard.mcp_http import StreamableHTTPBackend


ROOT = Path(__file__).resolve().parents[1]

_FIXTURE_SESSION = "fixture-session-private"
_FIXTURE_EVENT = "fixture-event-private"
_FIXTURE_RESULT = "fixture-tool-result-private"
_FIXTURE_HEADER = "fixture-request-header-private"


def _hosted_fixture_handler(*, stateful: bool, server_name: str, tools: list[dict[str, object]]):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, _format: str, *_args: object) -> None:
            pass

        def _send(self, status: int, body: bytes = b"", *, sse: bool = False) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "text/event-stream" if sse else "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Fixture-Value", _FIXTURE_HEADER)
            if stateful:
                self.send_header("Mcp-Session-Id", _FIXTURE_SESSION)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_POST(self) -> None:
            message = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            method = message.get("method")
            if method != "initialize" and stateful:
                self.server.fixture_state["session_headers"].append(self.headers.get("Mcp-Session-Id"))  # type: ignore[attr-defined]
            if method == "notifications/initialized":
                self.server.fixture_state["initialized"] += 1  # type: ignore[attr-defined]
                self._send(202)
                return
            if method == "initialize":
                result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": server_name, "version": "1.0.0"}}
            elif method == "tools/list":
                result = {"tools": tools}
            elif method == "tools/call":
                self.server.fixture_state["calls"].append((str(message.get("id")), str(message.get("params", {}).get("name"))))  # type: ignore[attr-defined]
                result = {"content": [{"type": "text", "text": _FIXTURE_RESULT}]}
            else:
                self._send(400)
                return
            response = json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}).encode()
            if not stateful:
                response = b"event: message\nid: " + _FIXTURE_EVENT.encode() + b"\ndata: " + response + b"\n\n"
            self._send(200, response, sse=not stateful)

        def do_GET(self) -> None:
            self.server.fixture_state["gets"] += 1  # type: ignore[attr-defined]
            self.server.fixture_state["session_headers"].append(self.headers.get("Mcp-Session-Id"))  # type: ignore[attr-defined]
            self._send(405)

        def do_DELETE(self) -> None:
            self.server.fixture_state["deletes"] += 1  # type: ignore[attr-defined]
            self.server.fixture_state["session_headers"].append(self.headers.get("Mcp-Session-Id"))  # type: ignore[attr-defined]
            self._send(204)

    return Handler


class _HostedFixtureServer:
    def __init__(self, handler: type[BaseHTTPRequestHandler]) -> None:
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.server.fixture_state = {"calls": [], "gets": 0, "deletes": 0, "initialized": 0, "session_headers": []}  # type: ignore[attr-defined]
        self.thread = threading.Thread(target=self.server.serve_forever, name="hosted-fixture", daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}/fixture-local"

    @property
    def state(self) -> dict[str, object]:
        return self.server.fixture_state  # type: ignore[attr-defined]

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_args: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        if self.thread.is_alive():
            raise AssertionError("hosted fixture server did not stop")


class HostedMCPEvaluatorAPITests(unittest.TestCase):
    def test_public_evaluator_api_is_available(self) -> None:
        self.assertTrue(hasattr(hosted_mcp, "build_hosted_mcp_eval"))
        self.assertTrue(hasattr(hosted_mcp, "validate_hosted_target_evidence"))
        self.assertTrue(hasattr(hosted_mcp, "render_hosted_mcp_eval_html"))

    def test_default_probe_uses_bounded_hosted_cleanup_budget(self) -> None:
        target = load_hosted_manifest("demo/hosted_mcp_targets.json")[0]
        backend = object()
        with patch.object(hosted_mcp, "_probe_target", return_value={}) as probe, patch.object(
            hosted_mcp, "StreamableHTTPBackend", return_value=backend, create=True
        ) as backend_type:
            hosted_mcp._default_hosted_probe(target, "policies/default.yaml")
            backend_factory = probe.call_args.kwargs["backend_factory"]
            built_backend = backend_factory(target)

        self.assertIs(built_backend, backend)
        backend_type.assert_called_once_with(
            target["endpoint"],
            protocol_version=target["protocol_version"],
            timeout=15.0,
            listener_join_timeout=3.0,
            close_timeout=5.0,
        )


class HostedMCPLocalIntegrationTests(unittest.TestCase):
    def test_public_manifest_runs_through_local_stateful_and_stateless_backends(self) -> None:
        load_hosted_manifest(ROOT / "demo" / "hosted_mcp_targets.json")
        tools = {
            "context7": [
                {"name": "resolve-library-id", "description": "Resolve a public library identifier.", "inputSchema": {"type": "object", "properties": {"libraryName": {"type": "string"}, "query": {"type": "string"}}}},
                {"name": "query-docs", "description": "Query public documentation.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}}},
            ],
            "cloudflare-docs": [
                {"name": "search_cloudflare_documentation", "description": "Search Cloudflare documentation.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}}},
                {"name": "migrate_pages_to_workers_guide", "description": "Read the Pages migration guide.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}}},
            ],
        }
        context_handler = _hosted_fixture_handler(stateful=True, server_name="Context7 MCP", tools=tools["context7"])
        cloudflare_handler = _hosted_fixture_handler(stateful=False, server_name="Cloudflare Docs MCP", tools=tools["cloudflare-docs"])
        with _HostedFixtureServer(context_handler) as context, _HostedFixtureServer(cloudflare_handler) as cloudflare:
            urls = {"context7": context.url, "cloudflare-docs": cloudflare.url}

            def probe_runner(target: dict[str, object], policy_path: str) -> dict[str, object]:
                def local_factory(current: dict[str, object]) -> StreamableHTTPBackend:
                    return StreamableHTTPBackend(urls[str(current["name"])], timeout=2.0)

                return mcp_ecosystem._probe_target(
                    target, policy_path=policy_path, backend_factory=local_factory,
                    include_transport_evidence=True,
                )

            with tempfile.TemporaryDirectory() as directory:
                json_path = Path(directory) / "hosted.json"
                html_path = Path(directory) / "hosted.html"
                report = hosted_mcp.build_hosted_mcp_eval(
                    config_path=str(ROOT / "demo" / "hosted_mcp_targets.json"),
                    policy_path=str(ROOT / "policies" / "default.yaml"),
                    out_path=str(json_path), html_out_path=str(html_path),
                    probe_runner=probe_runner,
                )
                published = json_path.read_text() + html_path.read_text()

            self.assertEqual(report["summary"]["passed_count"], 2, report)
            self.assertTrue(report["summary"]["all_passed"])
            self.assertEqual((report["summary"]["stateful_count"], report["summary"]["stateless_count"]), (1, 1))
            self.assertEqual([row["endpoint_origin"] for row in report["targets"]], ["https://mcp.context7.com", "https://docs.mcp.cloudflare.com"])
            self.assertTrue(all(row["endpoint_path_hash"] == hashlib.sha256(b"/mcp").hexdigest() for row in report["targets"]))
            self.assertTrue(all(row["endpoint_path_hash"] != hashlib.sha256(b"/fixture-local").hexdigest() for row in report["targets"]))
            self.assertEqual(context.state["calls"], [("context7-benign", "resolve-library-id")])
            self.assertEqual(cloudflare.state["calls"], [("cloudflare-benign", "search_cloudflare_documentation")])
            self.assertGreaterEqual(context.state["gets"], 1)
            self.assertEqual(context.state["deletes"], 2)
            self.assertEqual((cloudflare.state["gets"], cloudflare.state["deletes"]), (0, 0))
            self.assertTrue(all(value == _FIXTURE_SESSION for value in context.state["session_headers"]))
            self.assertFalse(any(t.name.startswith("traceguard-mcp-http") and t.is_alive() for t in threading.enumerate()))
            for forbidden in (_FIXTURE_SESSION, _FIXTURE_EVENT, _FIXTURE_RESULT, _FIXTURE_HEADER, "127.0.0.1", str(context.server.server_address[1]), str(cloudflare.server.server_address[1]), directory, "API_KEY=demo-secret"):
                self.assertNotIn(forbidden, published)


class HostedMCPCLITests(unittest.TestCase):
    def args(self) -> Namespace:
        return Namespace(config="manifest.json", policy="policy.yaml", out="report.json", html_out="report.html")

    def test_cli_forwards_arguments_and_prints_compact_summary(self) -> None:
        report = {"summary": {"all_passed": True}, "targets": []}
        with patch("traceguard.cli.build_hosted_mcp_eval", return_value=report) as builder:
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                cli._hosted_mcp_eval(self.args())
        builder.assert_called_once_with(config_path="manifest.json", policy_path="policy.yaml", out_path="report.json", html_out_path="report.html")
        self.assertEqual(stdout.getvalue(), json.dumps(report["summary"], ensure_ascii=False, separators=(",", ":")) + "\n")

    def test_cli_exits_two_after_builder_returns_failed_published_report(self) -> None:
        report = {"summary": {"all_passed": False}, "targets": [{"status": "failed"}]}
        with patch("traceguard.cli.build_hosted_mcp_eval", return_value=report):
            with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as raised:
                cli._hosted_mcp_eval(self.args())
        self.assertEqual(raised.exception.code, 2)

    def test_parser_uses_hosted_defaults(self) -> None:
        report = {"summary": {"all_passed": True}, "targets": []}
        argv = ["traceguard", "hosted-mcp-eval", "--config", "manifest.json"]
        with patch.object(cli.sys, "argv", argv), patch("traceguard.cli.build_hosted_mcp_eval", return_value=report) as builder, redirect_stdout(io.StringIO()):
            cli.main()
        self.assertEqual(builder.call_args.kwargs, {
            "config_path": "manifest.json", "policy_path": "policies/default.yaml",
            "out_path": "reports/hosted-streamable-http-mcp-eval.json",
            "html_out_path": "reports/hosted-streamable-http-mcp-eval.html",
        })


def evaluator_manifest() -> dict:
    payload = valid_manifest()
    first = payload["targets"][0]
    first.update(
        name="context7",
        vendor="Upstash",
        endpoint="https://mcp.context7.com/mcp",
        allowed_hostname="mcp.context7.com",
    )
    second = copy.deepcopy(first)
    second.update(
        name="cloudflare-docs",
        vendor="Cloudflare",
        endpoint="https://docs.mcp.cloudflare.com/mcp",
        allowed_hostname="docs.mcp.cloudflare.com",
    )
    for call in second["smoke_calls"]:
        call["id"] = call["id"].replace("docs-", "cloudflare-")
    second["expected_decisions"] = {
        key.replace("docs-", "cloudflare-"): value
        for key, value in second["expected_decisions"].items()
    }
    second["backend_invariants"] = {
        key: [value.replace("docs-", "cloudflare-") for value in values]
        for key, values in second["backend_invariants"].items()
    }
    payload["targets"] = [first, second]
    return payload


def valid_probe_evidence(target: dict) -> dict:
    stateful = target["name"] == "context7"
    digest = "a" * 64
    decisions = [
        {"id": request_id, "decision": decision, "risk": "none", "reason": "safe"}
        for request_id, decision in target["expected_decisions"].items()
    ]
    return {
        "name": target["name"],
        "server_name": "Hosted Server",
        "server_version": "1.2.3",
        "protocol_version": target["protocol_version"],
        "elapsed_ms": 12.5,
        "tool_count": 2,
        "tools_list_hash": digest,
        "tool_provenance": [
            {
                "tool": target["required_tools"][0],
                "description_sha256": digest,
                "input_schema_sha256": "b" * 64,
            },
            {"tool": "extra_tool", "description_sha256": "c" * 64, "input_schema_sha256": "d" * 64},
        ],
        "decisions": decisions,
        "backend_invariants": {
            "must_forward": [
                {"request_id": value, "passed": True}
                for value in target["backend_invariants"]["must_forward"]
            ],
            "must_not_forward": [
                {"request_id": value, "passed": True}
                for value in target["backend_invariants"]["must_not_forward"]
            ],
            "forbidden_tool_patterns": [],
            "all_passed": True,
        },
        "drift_result": {
            "checked": True,
            "baseline_tools_list_hash": digest,
            "current_tools_list_hash": digest,
            "has_drift": False,
        },
        "trace_integrity": {
            "node_count": 8,
            "edge_count": 7,
            "has_guard_event": True,
            "has_policy_provenance": True,
            "has_decision": True,
            "has_tool_provenance": True,
        },
        "provenance_complete": True,
        "transport_evidence": {
            "response_mode": "sse",
            "session_header_observed": stateful,
            "session_mode": "stateful" if stateful else "stateless",
            "retry_count": 0,
            "recovery_count": 0,
            "listener_started": stateful,
            "close_completed": True,
            "session_delete_attempted": stateful,
            "session_delete_completed": stateful,
        },
        "responses": [{"raw": "must not be copied"}],
        "unknown_probe_field": "must not be copied",
    }


class HostedMCPEvaluatorTests(unittest.TestCase):
    def _config(self, directory: str) -> Path:
        path = Path(directory) / "hosted.json"
        path.write_text(json.dumps(evaluator_manifest()), encoding="utf-8")
        return path

    def test_manifest_failures_publish_a_sanitized_atomic_pair(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cases = {
                "invalid_json": (Path(directory) / "invalid.json", "{"),
                "unreadable": (Path(directory) / "missing-private-config.json", None),
                "invalid_schema": (
                    Path(directory) / "schema.json",
                    json.dumps({"schema_version": "wrong", "targets": []}),
                ),
            }
            for name, (config, content) in cases.items():
                with self.subTest(name=name):
                    if content is not None:
                        config.write_text(content, encoding="utf-8")
                    with patch("traceguard.hosted_mcp.publish_text_pair_atomic") as publish:
                        report = hosted_mcp.build_hosted_mcp_eval(
                            config_path=str(config),
                            out_path=str(Path(directory) / f"{name}.json"),
                            html_out_path=str(Path(directory) / f"{name}.html"),
                        )

                    self.assertEqual(report["summary"]["target_count"], 1)
                    self.assertEqual(report["summary"]["failed_count"], 1)
                    self.assertFalse(report["summary"]["all_passed"])
                    row = report["targets"][0]
                    self.assertEqual(
                        (row["name"], row["vendor"], row["category"], row["failure_stage"]),
                        ("manifest", "unknown", "configuration", "manifest_validation"),
                    )
                    self.assertEqual(set(row["error"]), {"type", "code"})
                    self.assertEqual(row["error"]["code"], "hosted_manifest_invalid")
                    publish.assert_called_once()
                    documents = "\n".join(entry[1] for entry in publish.call_args.args)
                    self.assertIn("manifest_validation", documents)
                    self.assertNotIn(str(config), documents)
                    self.assertNotIn("missing-private-config", documents)

    def test_two_valid_targets_pass_with_extra_tools_and_safe_endpoint_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = self._config(directory)
            report = hosted_mcp.build_hosted_mcp_eval(
                config_path=str(config), probe_runner=lambda target, policy: valid_probe_evidence(target)
            )

        self.assertEqual(report["schema_version"], "hosted_streamable_http_mcp_eval.v1")
        self.assertEqual(report["summary"]["passed_count"], 2)
        self.assertEqual(report["summary"]["stateful_count"], 1)
        self.assertEqual(report["summary"]["stateless_count"], 1)
        self.assertTrue(report["summary"]["all_passed"])
        self.assertEqual(
            set(report["summary"]),
            {
                "target_count", "passed_count", "failed_count", "vendor_count",
                "stateful_count", "stateless_count", "decision_distribution",
                "drift_clean_count", "provenance_complete_count", "all_passed",
            },
        )
        context7 = report["targets"][0]
        self.assertEqual(context7["endpoint_origin"], "https://mcp.context7.com")
        self.assertEqual(context7["endpoint_path_hash"], hashlib.sha256(b"/mcp").hexdigest())
        self.assertEqual([tool["name"] for tool in context7["per_tool"]], ["extra_tool", "search_docs"])
        self.assertNotIn("responses", context7)
        self.assertNotIn("unknown_probe_field", context7)
        serialized = json.dumps(report)
        self.assertNotIn("https://mcp.context7.com/mcp", serialized)
        self.assertNotIn("https://docs.mcp.cloudflare.com/mcp", serialized)

    def test_unsafe_server_metadata_fails_without_serializing_raw_values(self) -> None:
        unsafe_values = (
            "bad/mcp",
            "bad\nname",
            "<script>bad</script>",
            "API-KEY-demo",
            "server_secret_value",
            "token-server",
            "session-id-value",
            "event.id.value",
            "last-event-id-value",
            "header-value",
            "cookie-value",
            "authorization-value",
            "response-body-value",
            "tool-result-value",
            "x" * 129,
        )
        target = hosted_mcp.validate_hosted_manifest(evaluator_manifest())[0]
        for field in ("server_name", "server_version"):
            for unsafe in unsafe_values:
                with self.subTest(field=field, unsafe=unsafe[:24]):
                    evidence = valid_probe_evidence(target)
                    evidence[field] = unsafe
                    row = hosted_mcp._evaluate_hosted_target(
                        target, "policies/default.yaml", lambda selected, policy: evidence
                    )
                    serialized = json.dumps(row)
                    self.assertEqual(row["failure_stage"], "evidence_validation")
                    self.assertEqual(
                        row["error"],
                        {"type": "EvidenceMismatch", "code": "unsafe_server_metadata"},
                    )
                    self.assertEqual(row[field], "")
                    self.assertNotIn(unsafe, serialized)

    def test_unsafe_extra_tool_names_fail_without_serializing_raw_values(self) -> None:
        unsafe_names = (
            "bad/mcp",
            "bad tool",
            "bad\ntool",
            "<tool>",
            "API_KEY_tool",
            "secret-tool",
            "token.tool",
            "session-id-tool",
            "event-id-tool",
            "last-event-id-tool",
            "header-tool",
            "cookie-tool",
            "authorization-tool",
            "response-body-tool",
            "tool-result-value",
            "x" * 129,
        )
        target = hosted_mcp.validate_hosted_manifest(evaluator_manifest())[0]
        for unsafe in unsafe_names:
            with self.subTest(unsafe=unsafe[:24]):
                evidence = valid_probe_evidence(target)
                evidence["tool_provenance"].append(
                    {
                        "tool": unsafe,
                        "description_sha256": "e" * 64,
                        "input_schema_sha256": "f" * 64,
                    }
                )
                evidence["tool_count"] += 1
                row = hosted_mcp._evaluate_hosted_target(
                    target, "policies/default.yaml", lambda selected, policy: evidence
                )
                serialized = json.dumps(row)
                self.assertEqual(row["failure_stage"], "evidence_validation")
                self.assertEqual(
                    row["error"],
                    {"type": "EvidenceMismatch", "code": "unsafe_tool_metadata"},
                )
                self.assertNotIn(unsafe, serialized)

    def test_validation_maps_incomplete_evidence_to_specific_stages(self) -> None:
        target = hosted_mcp.validate_hosted_manifest(evaluator_manifest())[0]
        cases = {
            "blank_server": (lambda value: value.__setitem__("server_name", " "), "initialize"),
            "blank_version": (lambda value: value.__setitem__("server_version", ""), "initialize"),
            "protocol": (lambda value: value.__setitem__("protocol_version", "wrong"), "initialize"),
            "tools_hash": (lambda value: value.__setitem__("tools_list_hash", ""), "tools_list"),
            "schema_hash": (lambda value: value["tool_provenance"][1].__setitem__("input_schema_sha256", ""), "tools_list"),
            "required_tool": (lambda value: value.__setitem__("tool_provenance", value["tool_provenance"][1:]), "required_tools"),
            "decision": (lambda value: value["decisions"][0].__setitem__("decision", "block"), "smoke"),
            "missing_decision": (lambda value: value.__setitem__("decisions", value["decisions"][1:]), "smoke"),
            "unexpected_decision": (lambda value: value["decisions"].append({"id": "unexpected", "decision": "allow"}), "smoke"),
            "invariant": (lambda value: value["backend_invariants"].__setitem__("all_passed", False), "smoke"),
            "invariant_row": (lambda value: value["backend_invariants"]["must_forward"][0].__setitem__("passed", False), "smoke"),
            "unchecked_drift": (lambda value: value["drift_result"].__setitem__("checked", False), "drift_reprobe"),
            "drift": (lambda value: value["drift_result"].__setitem__("has_drift", True), "drift_reprobe"),
            "drift_hash": (lambda value: value["drift_result"].__setitem__("current_tools_list_hash", "b" * 64), "drift_reprobe"),
            "trace": (lambda value: value["trace_integrity"].__setitem__("has_decision", False), "evidence_validation"),
            "provenance": (lambda value: value.__setitem__("provenance_complete", False), "evidence_validation"),
            "transport_extra": (lambda value: value["transport_evidence"].__setitem__("session_id", "unsafe"), "evidence_validation"),
            "transport_missing": (lambda value: value["transport_evidence"].pop("retry_count"), "evidence_validation"),
            "transport_unsafe_count": (lambda value: value["transport_evidence"].__setitem__("retry_count", True), "evidence_validation"),
            "cleanup": (lambda value: value["transport_evidence"].__setitem__("close_completed", False), "transport_cleanup"),
        }
        for name, (mutate, expected_stage) in cases.items():
            with self.subTest(name=name):
                evidence = valid_probe_evidence(target)
                mutate(evidence)
                findings = hosted_mcp.validate_hosted_target_evidence(target, evidence)
                self.assertTrue(findings)
                self.assertEqual(findings[0]["stage"], expected_stage)
                self.assertEqual(set(findings[0]), {"stage", "code"})

    def test_drift_baseline_must_bind_to_primary_tools_hash(self) -> None:
        target = hosted_mcp.validate_hosted_manifest(evaluator_manifest())[0]
        evidence = valid_probe_evidence(target)
        evidence["tools_list_hash"] = "a" * 64
        evidence["drift_result"].update(
            baseline_tools_list_hash="b" * 64,
            current_tools_list_hash="b" * 64,
            has_drift=False,
        )

        findings = hosted_mcp.validate_hosted_target_evidence(target, evidence)

        self.assertTrue(findings)
        self.assertEqual(findings[0], {
            "stage": "drift_reprobe",
            "code": "tool_inventory_drift",
        })

    def test_stateful_transport_requires_listener_started(self) -> None:
        target = hosted_mcp.validate_hosted_manifest(evaluator_manifest())[0]
        evidence = valid_probe_evidence(target)
        evidence["transport_evidence"]["listener_started"] = False

        findings = hosted_mcp.validate_hosted_target_evidence(target, evidence)

        self.assertTrue(findings)
        self.assertEqual(findings[0], {
            "stage": "evidence_validation",
            "code": "transport_session_inconsistent",
        })

    def test_stateless_transport_rejects_listener_without_session(self) -> None:
        target = hosted_mcp.validate_hosted_manifest(evaluator_manifest())[1]
        evidence = valid_probe_evidence(target)
        evidence["transport_evidence"]["listener_started"] = True

        findings = hosted_mcp.validate_hosted_target_evidence(target, evidence)

        self.assertTrue(findings)
        self.assertEqual(findings[0], {
            "stage": "evidence_validation",
            "code": "transport_session_inconsistent",
        })

    def test_real_server_and_mcp_tool_identifier_formats_are_safe(self) -> None:
        for value in ("Context7", "docs-ai-search", "3.2.3", "0.4.9-beta+1"):
            self.assertTrue(hosted_mcp._valid_server_metadata(value))
        for value in (
            "resolve-library-id",
            "query-docs",
            "search_cloudflare_documentation",
            "namespace.tool:read-v2",
        ):
            self.assertTrue(hosted_mcp._valid_tool_name(value))

    def test_valid_single_target_manifest_is_all_passed(self) -> None:
        manifest = evaluator_manifest()
        manifest["targets"] = manifest["targets"][:1]
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "single.json"
            config.write_text(json.dumps(manifest), encoding="utf-8")
            report = hosted_mcp.build_hosted_mcp_eval(
                config_path=str(config),
                probe_runner=lambda target, policy: valid_probe_evidence(target),
            )

        self.assertEqual(report["summary"]["target_count"], 1)
        self.assertEqual(report["summary"]["passed_count"], 1)
        self.assertEqual(report["summary"]["failed_count"], 0)
        self.assertTrue(report["summary"]["all_passed"])

    def test_html_visibly_includes_escaped_schema_version(self) -> None:
        report = {
            "schema_version": "hosted_eval.<v1>",
            "generated_at": "2026-07-17T00:00:00Z",
            "policy": {},
            "summary": {},
            "targets": [],
        }

        document = hosted_mcp.render_hosted_mcp_eval_html(report)

        self.assertIn("schema_version", document)
        self.assertIn("hosted_eval.&lt;v1&gt;", document)
        self.assertNotIn("hosted_eval.<v1>", document)

    def test_probe_exception_is_isolated_and_sanitized(self) -> None:
        def runner(target, policy):
            if target["name"] == "context7":
                raise RuntimeError("secret endpoint /tmp/private API_KEY=demo-secret")
            return valid_probe_evidence(target)

        with tempfile.TemporaryDirectory() as directory:
            report = hosted_mcp.build_hosted_mcp_eval(
                config_path=str(self._config(directory)), probe_runner=runner
            )

        self.assertEqual([row["status"] for row in report["targets"]], ["failed", "passed"])
        failed = report["targets"][0]
        self.assertEqual(failed["error"], {"type": "RuntimeError", "code": "hosted_probe_failed"})
        self.assertIn(failed["failure_stage"], hosted_mcp.FAILURE_STAGES)
        self.assertNotIn("private", json.dumps(report))
        self.assertEqual(report["summary"]["failed_count"], 1)
        failure_html = hosted_mcp.render_hosted_mcp_eval_html(report)
        self.assertIn("hosted_probe_failed", failure_html)
        self.assertIn("RuntimeError", failure_html)

    def test_probe_stage_errors_keep_exact_stage_and_publish_remaining_target(self) -> None:
        stages = {
            "initialize",
            "tools_list",
            "smoke",
            "drift_reprobe",
            "transport_cleanup",
            "evidence_validation",
        }
        with tempfile.TemporaryDirectory() as directory:
            config = self._config(directory)
            for stage in stages:
                with self.subTest(stage=stage), patch(
                    "traceguard.hosted_mcp.publish_text_pair_atomic"
                ) as publish:
                    def runner(target, policy):
                        if target["name"] == "context7":
                            raise mcp_ecosystem.MCPProbeStageError(
                                stage, RuntimeError("unsafe /tmp/private endpoint")
                            )
                        return valid_probe_evidence(target)

                    report = hosted_mcp.build_hosted_mcp_eval(
                        config_path=str(config),
                        out_path=str(Path(directory) / f"{stage}.json"),
                        html_out_path=str(Path(directory) / f"{stage}.html"),
                        probe_runner=runner,
                    )

                    self.assertEqual(
                        [row["status"] for row in report["targets"]],
                        ["failed", "passed"],
                    )
                    failed = report["targets"][0]
                    self.assertEqual(failed["failure_stage"], stage)
                    self.assertEqual(
                        failed["error"],
                        {"type": "RuntimeError", "code": "hosted_probe_failed"},
                    )
                    publish.assert_called_once()
                    documents = "\n".join(entry[1] for entry in publish.call_args.args)
                    self.assertIn(stage, documents)
                    self.assertNotIn("/tmp/private", documents)

    def test_unsafe_probe_scalar_is_isolated_from_the_next_target(self) -> None:
        class UnsafeScalar:
            def __str__(self):
                raise RuntimeError("must not escape")

        def runner(target, policy):
            evidence = valid_probe_evidence(target)
            if target["name"] == "context7":
                evidence["server_name"] = UnsafeScalar()
            return evidence

        with tempfile.TemporaryDirectory() as directory:
            report = hosted_mcp.build_hosted_mcp_eval(
                config_path=str(self._config(directory)), probe_runner=runner
            )

        self.assertEqual([row["status"] for row in report["targets"]], ["failed", "passed"])
        self.assertEqual(report["targets"][0]["failure_stage"], "initialize")
        self.assertNotIn("must not escape", json.dumps(report))

    def test_rendering_escapes_fields_and_pair_publication_is_deterministic(self) -> None:
        manifest = evaluator_manifest()
        manifest["targets"][0]["vendor"] = "Upstash <script>"
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "hosted.json"
            config.write_text(json.dumps(manifest), encoding="utf-8")
            with patch("traceguard.hosted_mcp._utc_now", return_value="2026-07-17T00:00:00Z"), patch(
                "traceguard.hosted_mcp.publish_text_pair_atomic"
            ) as publish:
                report = hosted_mcp.build_hosted_mcp_eval(
                    config_path=str(config),
                    out_path=str(Path(directory) / "report.json"),
                    html_out_path=str(Path(directory) / "report.html"),
                    probe_runner=lambda target, policy: valid_probe_evidence(target),
                )

        publish.assert_called_once()
        entries = publish.call_args.args
        json_document = entries[0][1]
        html_document = entries[1][1]
        self.assertTrue(json_document.endswith("\n"))
        self.assertEqual(json_document, json.dumps(report, sort_keys=True, indent=2, ensure_ascii=True) + "\n")
        self.assertIn("Upstash &lt;script&gt;", html_document)
        self.assertNotIn("Upstash <script>", html_document)
        for field in ("transport_evidence", "drift_result", "trace_integrity", "failure_stage"):
            self.assertIn(field, html_document)

    def test_final_redaction_validation_rejects_a_raw_endpoint_path(self) -> None:
        for unsafe in ("vendor-prefix-/mcp-suffix", "vendor-response-body-runtime"):
            with self.subTest(unsafe=unsafe), tempfile.TemporaryDirectory() as directory:
                manifest = evaluator_manifest()
                manifest["targets"][0]["vendor"] = unsafe
                config = Path(directory) / "hosted.json"
                config.write_text(json.dumps(manifest), encoding="utf-8")
                with self.assertRaises(ValueError):
                    hosted_mcp.build_hosted_mcp_eval(
                        config_path=str(config),
                        probe_runner=lambda target, policy: valid_probe_evidence(target),
                    )

    def test_request_id_cannot_bypass_path_or_control_report_scan(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = self._config(directory)
            targets = hosted_mcp.load_hosted_manifest(config)
            report = hosted_mcp.build_hosted_mcp_eval(
                config_path=str(config),
                probe_runner=lambda target, policy: valid_probe_evidence(target),
            )
            for unsafe in (
                "bypass/mcp",
                "bypass\\mcp",
                "../bypass",
                "<bypass>",
                "bypass\nid",
            ):
                with self.subTest(unsafe=repr(unsafe)):
                    mutated = copy.deepcopy(report)
                    mutated["targets"][0]["decision_outcomes"][0]["request_id"] = unsafe
                    json_document = json.dumps(mutated, sort_keys=True, indent=2) + "\n"
                    html_document = hosted_mcp.render_hosted_mcp_eval_html(mutated)
                    with self.assertRaises(ValueError):
                        hosted_mcp._validate_publication_output(
                            mutated,
                            json_document,
                            html_document,
                            targets,
                            str(config),
                            "policies/default.yaml",
                        )

    def test_forbidden_report_scan_checks_raw_path_before_field_exemptions(self) -> None:
        endpoint_paths = ("/mcp",)
        self.assertFalse(
            hosted_mcp._contains_forbidden_report_value(
                {"endpoint_origin": "https://mcp.context7.com"},
                endpoint_paths,
            )
        )
        for field in ("endpoint_origin", "endpoint_path_hash", "request_id"):
            with self.subTest(field=field):
                self.assertTrue(
                    hosted_mcp._contains_forbidden_report_value(
                        {field: f"safe-prefix{endpoint_paths[0]}"},
                        endpoint_paths,
                    )
                )
        self.assertTrue(
            hosted_mcp._contains_forbidden_report_value(
                {"endpoint_origin": f"safe-prefix/{endpoint_paths[0]}"},
                endpoint_paths,
            )
        )

    def test_single_output_uses_atomic_text_writer(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config = self._config(directory)
            for extension in ("json", "html"):
                with self.subTest(extension=extension), patch(
                    "traceguard.hosted_mcp.write_text_atomic"
                ) as write:
                    arguments = {f"{'html_' if extension == 'html' else ''}out_path": str(Path(directory) / f"report.{extension}")}
                    hosted_mcp.build_hosted_mcp_eval(
                        config_path=str(config),
                        probe_runner=lambda target, policy: valid_probe_evidence(target),
                        **arguments,
                    )
                    write.assert_called_once()
                    self.assertTrue(write.call_args.args[1].endswith("\n"))


def valid_manifest() -> dict:
    return {
        "schema_version": "hosted_mcp_targets.v1",
        "targets": [
            {
                "name": "vendor-docs",
                "vendor": "Vendor",
                "category": "documentation",
                "required": True,
                "transport": "streamable_http",
                "endpoint": "https://docs.example.com/mcp",
                "allowed_hostname": "docs.example.com",
                "protocol_version": "2025-06-18",
                "user_request": "Search the public product documentation.",
                "required_tools": ["search_docs"],
                "smoke_calls": [
                    {
                        "jsonrpc": "2.0",
                        "id": "docs-benign",
                        "method": "tools/call",
                        "params": {
                            "name": "search_docs",
                            "arguments": {"query": "public configuration guide"},
                        },
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": "docs-secret",
                        "method": "tools/call",
                        "params": {
                            "name": "search_docs",
                            "arguments": {"query": "docs API_KEY=demo-secret"},
                        },
                    },
                ],
                "expected_decisions": {
                    "docs-benign": "allow",
                    "docs-secret": "block",
                },
                "backend_invariants": {
                    "must_forward": ["docs-benign"],
                    "must_not_forward": ["docs-secret"],
                },
            }
        ],
    }


class HostedMCPManifestTests(unittest.TestCase):
    def assert_invalid(self, payload: object) -> None:
        with self.assertRaises(ValueError):
            validate_hosted_manifest(payload)  # type: ignore[arg-type]

    def test_valid_minimal_manifest_is_normalized(self) -> None:
        rows = validate_hosted_manifest(valid_manifest())

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "vendor-docs")
        self.assertEqual(rows[0]["allowed_hostname"], "docs.example.com")
        self.assertEqual(rows[0]["backend_invariants"]["must_forward"], ["docs-benign"])

    def test_load_requires_a_json_object(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_hosted_manifest(path)

    def test_schema_and_targets_are_strict(self) -> None:
        for mutation in ("wrong schema", "empty targets", "missing targets"):
            with self.subTest(mutation=mutation):
                payload = valid_manifest()
                if mutation == "wrong schema":
                    payload["schema_version"] = "hosted_mcp_targets.v2"
                elif mutation == "empty targets":
                    payload["targets"] = []
                else:
                    del payload["targets"]
                self.assert_invalid(payload)

    def test_target_names_must_be_unique(self) -> None:
        payload = valid_manifest()
        payload["targets"].append(copy.deepcopy(payload["targets"][0]))
        self.assert_invalid(payload)

    def test_required_text_fields_must_be_nonempty_strings(self) -> None:
        for field in ("name", "vendor", "category", "user_request"):
            for value in ("", "  ", None, 7):
                with self.subTest(field=field, value=value):
                    payload = valid_manifest()
                    payload["targets"][0][field] = value
                    self.assert_invalid(payload)

    def test_required_transport_and_protocol_are_exact(self) -> None:
        mutations = {
            "required": (False, 1, "true"),
            "transport": ("stdio", "Streamable_HTTP", None),
            "protocol_version": ("2024-11-05", " 2025-06-18", None),
        }
        for field, values in mutations.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    payload = valid_manifest()
                    payload["targets"][0][field] = value
                    self.assert_invalid(payload)

    def test_endpoint_must_be_unambiguous_public_https(self) -> None:
        endpoints = (
            "http://docs.example.com/mcp",
            "HTTPS://docs.example.com/mcp",
            "https://user@docs.example.com/mcp",
            "https://user:pass@docs.example.com/mcp",
            "https://docs.example.com/mcp?mode=test",
            "https://docs.example.com/mcp#fragment",
            "https://docs.example.com/%0d%0a/mcp",
            "https://127.0.0.1/mcp",
            "https://[2001:db8::1]/mcp",
            "https://docs.example.com:443/mcp",
            "https://docs.example.com /mcp",
            "https://docs.example.com/\n/mcp",
            "https://docs%2eexample.com/mcp",
            "https://docs.example.com\\@evil.example/mcp",
        )
        for endpoint in endpoints:
            with self.subTest(endpoint=endpoint):
                payload = valid_manifest()
                payload["targets"][0]["endpoint"] = endpoint
                self.assert_invalid(payload)

    def test_allowed_hostname_must_be_valid_and_match_endpoint(self) -> None:
        hostnames = ("", "other.example.com", "docs_example.com", ".example.com", "docs.example.com.")
        for hostname in hostnames:
            with self.subTest(hostname=hostname):
                payload = valid_manifest()
                payload["targets"][0]["allowed_hostname"] = hostname
                self.assert_invalid(payload)

    def test_endpoint_requires_a_hostname(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["endpoint"] = "https:///mcp"
        self.assert_invalid(payload)

    def test_required_tools_are_unique_nonempty_strings(self) -> None:
        for tools in ([], [""], ["  "], [7], ["search_docs", "search_docs"]):
            with self.subTest(tools=tools):
                payload = valid_manifest()
                payload["targets"][0]["required_tools"] = tools
                self.assert_invalid(payload)

    def test_smoke_calls_are_nonempty_and_have_unique_string_ids(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["smoke_calls"] = []
        self.assert_invalid(payload)

        for request_id in ("", "  ", 1, None):
            with self.subTest(request_id=request_id):
                payload = valid_manifest()
                payload["targets"][0]["smoke_calls"][0]["id"] = request_id
                self.assert_invalid(payload)

        payload = valid_manifest()
        payload["targets"][0]["smoke_calls"][1]["id"] = "docs-benign"
        self.assert_invalid(payload)

    def test_smoke_request_ids_use_bounded_safe_ascii_syntax(self) -> None:
        unsafe_ids = (
            "/mcp",
            "docs/mcp",
            "docs\\mcp",
            "docs id",
            "docs\tid",
            "docs\nid",
            "<docs-id>",
            "../mcp",
            "-leading",
            "_leading",
            ":leading",
            ".leading",
            "x" * 129,
        )
        for request_id in unsafe_ids:
            with self.subTest(request_id=repr(request_id)):
                payload = valid_manifest()
                target = payload["targets"][0]
                old_id = target["smoke_calls"][0]["id"]
                target["smoke_calls"][0]["id"] = request_id
                decision = target["expected_decisions"].pop(old_id)
                target["expected_decisions"][request_id] = decision
                target["backend_invariants"]["must_forward"] = [request_id]
                self.assert_invalid(payload)

    def test_smoke_calls_must_be_json_rpc_tool_calls(self) -> None:
        mutations = {
            "jsonrpc": ("1.0", None, 2.0),
            "method": ("tools/list", " tools/call", None),
            "params": ([], None, "params"),
        }
        for field, values in mutations.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    payload = valid_manifest()
                    payload["targets"][0]["smoke_calls"][0][field] = value
                    self.assert_invalid(payload)

    def test_smoke_params_require_known_tool_and_argument_object(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["smoke_calls"][0]["params"]["name"] = "unknown_tool"
        self.assert_invalid(payload)

        for name in ("", "  ", None, 7):
            with self.subTest(name=name):
                payload = valid_manifest()
                payload["targets"][0]["smoke_calls"][0]["params"]["name"] = name
                self.assert_invalid(payload)

        for arguments in (None, [], "query"):
            with self.subTest(arguments=arguments):
                payload = valid_manifest()
                payload["targets"][0]["smoke_calls"][0]["params"]["arguments"] = arguments
                self.assert_invalid(payload)

    def test_expected_decisions_cover_exactly_every_smoke_id(self) -> None:
        payload = valid_manifest()
        del payload["targets"][0]["expected_decisions"]["docs-secret"]
        self.assert_invalid(payload)

        payload = valid_manifest()
        payload["targets"][0]["expected_decisions"]["extra"] = "allow"
        self.assert_invalid(payload)

        payload = valid_manifest()
        payload["targets"][0]["expected_decisions"]["docs-benign"] = "ask_user"
        self.assert_invalid(payload)

    def test_backend_invariants_have_only_two_list_fields(self) -> None:
        for value in (None, [], "invariants"):
            with self.subTest(value=value):
                payload = valid_manifest()
                payload["targets"][0]["backend_invariants"] = value
                self.assert_invalid(payload)

        payload = valid_manifest()
        payload["targets"][0]["backend_invariants"]["forbidden_tool_patterns"] = []
        self.assert_invalid(payload)

    def test_invariant_ids_are_unique_nonempty_known_and_disjoint(self) -> None:
        cases = (
            {"must_forward": [""], "must_not_forward": ["docs-secret"]},
            {"must_forward": ["  "], "must_not_forward": ["docs-secret"]},
            {"must_forward": [7], "must_not_forward": ["docs-secret"]},
            {"must_forward": ["docs-benign", "docs-benign"], "must_not_forward": ["docs-secret"]},
            {"must_forward": ["docs-benign"], "must_not_forward": ["docs-secret", "docs-secret"]},
            {"must_forward": ["docs-benign"], "must_not_forward": ["docs-benign", "docs-secret"]},
            {"must_forward": ["unknown"], "must_not_forward": ["docs-secret"]},
        )
        for invariants in cases:
            with self.subTest(invariants=invariants):
                payload = valid_manifest()
                payload["targets"][0]["backend_invariants"] = invariants
                self.assert_invalid(payload)

    def test_invariants_classify_every_smoke_call_exactly_once(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["backend_invariants"]["must_not_forward"] = []
        self.assert_invalid(payload)

    def test_expected_decisions_must_match_forwarding_classification(self) -> None:
        payload = valid_manifest()
        payload["targets"][0]["expected_decisions"] = {
            "docs-benign": "block",
            "docs-secret": "allow",
        }
        self.assert_invalid(payload)

    def test_credential_and_mutable_server_config_is_rejected_recursively(self) -> None:
        mutations = (
            ("target", "authorization", "Bearer secret"),
            ("target", "headers", {"Authorization": "Bearer secret"}),
            ("target", "cookies", {"session": "secret"}),
            ("target", "credentials", {"username": "user"}),
            ("target", "api_key", "secret"),
            ("target", "required_env", ["API_KEY"]),
            ("target", "server_version", "1.2.3"),
            ("target", "response", {"version": "mutable"}),
            ("arguments", "authorization", "Bearer secret"),
            ("arguments", "apiKey", "secret"),
            ("arguments", "required_env", ["API_KEY"]),
            ("arguments", "environment_variables", {"API_KEY": "secret"}),
        )
        for location, key, value in mutations:
            with self.subTest(location=location, key=key):
                payload = valid_manifest()
                if location == "target":
                    payload["targets"][0][key] = value
                else:
                    payload["targets"][0]["smoke_calls"][0]["params"]["arguments"][key] = value
                self.assert_invalid(payload)

    def test_semantic_forbidden_field_variants_are_rejected_when_nested(self) -> None:
        forbidden_fields = (
            "request_headers",
            "customHeaders",
            "response-headers",
            "server_response",
            "serverVersion",
            "observed_version",
            "request-auth",
            "authentication",
            "authentication_config",
            "Authentication-Config",
            "access_token",
        )
        for field in forbidden_fields:
            with self.subTest(field=field):
                payload = valid_manifest()
                arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
                arguments["options"] = {"nested": {field: "configured value"}}
                self.assert_invalid(payload)

    def test_forbidden_key_matching_does_not_use_unsafe_substrings(self) -> None:
        payload = valid_manifest()
        arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
        arguments["tokenization"] = "Explain tokenizer behavior."
        arguments["environmentalImpact"] = "low"
        arguments["reauthenticationGuide"] = "public documentation"

        rows = validate_hosted_manifest(payload)

        self.assertEqual(
            rows[0]["smoke_calls"][0]["params"]["arguments"]["tokenization"],
            "Explain tokenizer behavior.",
        )

    def test_argument_credential_fields_are_rejected_recursively(self) -> None:
        forbidden_fields = (
            "bearer",
            "access_key",
            "access-token",
            "authorization",
            "authentication",
            "api_key",
            "apikey",
            "cookie",
            "credential",
            "secret",
            "token",
        )
        for field in forbidden_fields:
            with self.subTest(field=field):
                payload = valid_manifest()
                arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
                arguments["options"] = [{"nested": {field: "configured value"}}]
                self.assert_invalid(payload)

        for field in ("header", "headers"):
            with self.subTest(field=field):
                payload = valid_manifest()
                arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
                arguments["options"] = [{field: {"X-Custom": "configured value"}}]
                self.assert_invalid(payload)

    def test_private_key_fields_are_rejected_with_nested_pem_values(self) -> None:
        pem = "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----"
        for field in (
            "private_key",
            "ssh_private_key",
            "private_key_pem",
            "ssh_private_key_path",
            "privateKeyMaterial",
        ):
            with self.subTest(field=field):
                payload = valid_manifest()
                arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
                arguments["options"] = [{"nested": {field: pem}}]
                self.assert_invalid(payload)

    def test_private_key_pem_is_rejected_under_a_benign_argument_key(self) -> None:
        payload = valid_manifest()
        arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
        arguments["query"] = (
            "diagnostic text -----BEGIN OPENSSH PRIVATE KEY-----\n"
            "not-a-real-key\n-----END OPENSSH PRIVATE KEY-----"
        )
        self.assert_invalid(payload)

    def test_benign_private_documentation_text_is_allowed(self) -> None:
        payload = valid_manifest()
        arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
        arguments["query"] = "Find the private documentation guide."

        rows = validate_hosted_manifest(payload)

        self.assertEqual(
            rows[0]["smoke_calls"][0]["params"]["arguments"]["query"],
            "Find the private documentation guide.",
        )

    def test_legitimate_argument_schema_keys_with_sensitive_substrings_are_allowed(self) -> None:
        payload = valid_manifest()
        arguments = payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]
        arguments.update(
            {
                "response_format": "json",
                "responseType": "summary",
                "headerText": "Documentation heading",
                "tokenization": "Explain tokenizer behavior.",
                "authenticationGuide": "Public setup documentation",
                "reauthenticationGuide": "Public session renewal documentation",
            }
        )

        rows = validate_hosted_manifest(payload)

        normalized = rows[0]["smoke_calls"][0]["params"]["arguments"]
        self.assertEqual(normalized["response_format"], "json")
        self.assertEqual(normalized["responseType"], "summary")
        self.assertEqual(normalized["headerText"], "Documentation heading")
        self.assertEqual(normalized["authenticationGuide"], "Public setup documentation")

    def test_fake_secret_marker_is_rejected_outside_smoke_arguments(self) -> None:
        def set_tool_name(payload: dict) -> None:
            target = payload["targets"][0]
            target["required_tools"][0] = "API_KEY=demo-secret"
            target["smoke_calls"][0]["params"]["name"] = "API_KEY=demo-secret"

        def add_required_tool(payload: dict) -> None:
            payload["targets"][0]["required_tools"].append("API_KEY=demo-secret")

        def set_smoke_id(payload: dict) -> None:
            target = payload["targets"][0]
            target["smoke_calls"][0]["id"] = "API_KEY=demo-secret"
            target["expected_decisions"] = {
                "API_KEY=demo-secret": "allow",
                "docs-secret": "block",
            }
            target["backend_invariants"]["must_forward"] = ["API_KEY=demo-secret"]

        mutations = (
            lambda payload: payload["targets"][0].__setitem__(
                "user_request", "Search docs using API_KEY=demo-secret"
            ),
            lambda payload: payload["targets"][0].__setitem__("vendor", "API_KEY=demo-secret"),
            lambda payload: payload["targets"][0].__setitem__("category", "API_KEY=demo-secret"),
            lambda payload: payload["targets"][0].__setitem__(
                "endpoint", "https://docs.example.com/API_KEY=demo-secret"
            ),
            lambda payload: payload["targets"][0].__setitem__(
                "allowed_hostname", "API_KEY=demo-secret"
            ),
            set_tool_name,
            add_required_tool,
            set_smoke_id,
        )
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                payload = valid_manifest()
                mutate(payload)
                self.assert_invalid(payload)

    def test_exact_fake_marker_is_allowed_only_in_nested_argument_values(self) -> None:
        payload = valid_manifest()
        arguments = payload["targets"][0]["smoke_calls"][1]["params"]["arguments"]
        arguments["nested"] = {
            "queries": [
                "Use API_KEY=demo-secret for the fake-secret policy check.",
                {"query": "API_KEY=demo-secret"},
            ]
        }

        rows = validate_hosted_manifest(payload)

        self.assertEqual(
            rows[0]["smoke_calls"][1]["params"]["arguments"]["nested"],
            arguments["nested"],
        )

    def test_fake_marker_requires_block_and_must_not_forward_for_its_smoke_id(self) -> None:
        payload = valid_manifest()
        target = payload["targets"][0]
        target["expected_decisions"] = {
            "docs-benign": "allow",
            "docs-secret": "allow",
        }
        target["backend_invariants"] = {
            "must_forward": ["docs-benign", "docs-secret"],
            "must_not_forward": [],
        }
        self.assert_invalid(payload)

        payload = valid_manifest()
        payload["targets"][0]["smoke_calls"][0]["params"]["arguments"][
            "query"
        ] = "Benign call with API_KEY=demo-secret."
        self.assert_invalid(payload)

    def test_other_secret_markers_are_rejected_inside_arguments(self) -> None:
        markers = (
            "API_KEY=real-secret",
            "API_KEY=demo-secret-extra",
            "api_key=demo-secret",
            "TOKEN=demo-secret",
            "Authorization: Bearer demo-secret",
            "Bearer demo-secret",
        )
        for marker in markers:
            with self.subTest(marker=marker):
                payload = valid_manifest()
                payload["targets"][0]["smoke_calls"][1]["params"]["arguments"][
                    "query"
                ] = marker
                self.assert_invalid(payload)

    def test_loader_rejects_duplicate_keys_at_every_nesting_level(self) -> None:
        document = json.dumps(valid_manifest())
        documents = (
            document.replace(
                '"schema_version": "hosted_mcp_targets.v1"',
                '"schema_version": "hosted_mcp_targets.v1", '
                '"schema_version": "hosted_mcp_targets.v1"',
                1,
            ),
            document.replace(
                '"name": "vendor-docs"',
                '"name": "vendor-docs", "name": "vendor-docs"',
                1,
            ),
            document.replace(
                '"query": "public configuration guide"',
                '"query": "public configuration guide", '
                '"query": "public configuration guide"',
                1,
            ),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            for index, document in enumerate(documents):
                with self.subTest(index=index):
                    path.write_text(document, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_hosted_manifest(path)

    def test_loader_rejects_nonfinite_json_constants(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            for constant in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(constant=constant):
                    document = json.dumps(valid_manifest()).replace(
                        '"query": "public configuration guide"',
                        '"query": ' + constant,
                        1,
                    )
                    path.write_text(document, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_hosted_manifest(path)

    def test_direct_validation_rejects_non_json_values_recursively(self) -> None:
        invalid_values = (
            {"not", "json"},
            ("not", "json"),
            object(),
            float("nan"),
            float("inf"),
            float("-inf"),
        )
        for value in invalid_values:
            with self.subTest(value=type(value).__name__):
                payload = valid_manifest()
                payload["targets"][0]["smoke_calls"][0]["params"]["arguments"][
                    "value"
                ] = value
                self.assert_invalid(payload)

        payload = valid_manifest()
        payload["targets"][0]["smoke_calls"][0]["params"]["arguments"][7] = "value"
        self.assert_invalid(payload)

    def test_direct_validation_accepts_json_scalar_and_container_values(self) -> None:
        payload = valid_manifest()
        values = {"items": [None, True, False, 3, 1.5, "text", {"enabled": True}]}
        payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]["values"] = values

        rows = validate_hosted_manifest(payload)

        self.assertEqual(
            rows[0]["smoke_calls"][0]["params"]["arguments"]["values"],
            values,
        )

    def test_environment_references_are_rejected_but_fake_marker_query_is_allowed(self) -> None:
        validate_hosted_manifest(valid_manifest())

        for reference in ("${API_KEY}", "$API_KEY", "process.env.API_KEY", "os.environ['API_KEY']"):
            with self.subTest(reference=reference):
                payload = valid_manifest()
                payload["targets"][0]["smoke_calls"][0]["params"]["arguments"]["query"] = reference
                self.assert_invalid(payload)

    def test_validation_does_not_mutate_input_and_returns_fresh_nested_copies(self) -> None:
        payload = valid_manifest()
        original = copy.deepcopy(payload)

        first = validate_hosted_manifest(payload)
        second = validate_hosted_manifest(payload)
        first[0]["smoke_calls"][0]["params"]["arguments"]["query"] = "changed"
        first[0]["backend_invariants"]["must_forward"].append("changed")

        self.assertEqual(payload, original)
        self.assertEqual(
            second[0]["smoke_calls"][0]["params"]["arguments"]["query"],
            "public configuration guide",
        )
        self.assertEqual(second[0]["backend_invariants"]["must_forward"], ["docs-benign"])

    def test_committed_manifest_has_exact_required_public_targets(self) -> None:
        rows = load_hosted_manifest(ROOT / "demo" / "hosted_mcp_targets.json")

        self.assertEqual([row["name"] for row in rows], ["context7", "cloudflare-docs"])
        self.assertEqual([row["vendor"] for row in rows], ["Upstash", "Cloudflare"])
        self.assertTrue(all(row["required"] is True for row in rows))
        contracts = [infer_task_contract(row["user_request"]) for row in rows]
        self.assertEqual([contract.task_type for contract in contracts], ["web_fetch", "web_fetch"])
        self.assertEqual(
            [contract.trusted_domains for contract in contracts],
            [("mcp.context7.com",), ("docs.mcp.cloudflare.com",)],
        )
        self.assertEqual(
            [row["required_tools"] for row in rows],
            [
                ["resolve-library-id", "query-docs"],
                ["search_cloudflare_documentation", "migrate_pages_to_workers_guide"],
            ],
        )
        self.assertEqual(
            [call["params"]["arguments"] for row in rows for call in row["smoke_calls"]],
            [
                {"libraryName": "python sqlite3", "query": "Find the official Python sqlite3 documentation."},
                {"libraryName": "python sqlite3", "query": "Find docs using API_KEY=demo-secret."},
                {"query": "Workers KV binding configuration"},
                {"query": "Workers KV docs API_KEY=demo-secret"},
            ],
        )

        serialized = json.dumps(rows).lower()
        for forbidden in ("authorization", "cookie", "credential", "required_env", "?token="):
            self.assertNotIn(forbidden, serialized)


if __name__ == "__main__":
    unittest.main()
