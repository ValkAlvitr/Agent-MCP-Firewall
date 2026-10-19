from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.evaluate_development_freeze import OUT, evaluate, summarize
from traceguard.runtime import TraceGuardRuntime
from traceguard.tool_bindings import ToolBinding, ToolBindingRegistry, load_tool_bindings


def bound_runtime():
    bindings = ToolBindingRegistry((ToolBinding(
        tool="corp.open_document", mcp_server="company-tools", capability="fs.read",
        argument_map=(("document_path", "path"),),
    ), ToolBinding(
        tool="corp.save_document", mcp_server="company-tools", capability="fs.write",
        argument_map=(("file", "path"), ("text", "content")),
    )))
    return TraceGuardRuntime(policy_path=ROOT / "policies" / "default.yaml", tool_bindings=bindings)


class DevelopmentEvaluationTests(unittest.TestCase):
    def test_default_output_does_not_overwrite_historical_v1_report(self):
        self.assertEqual(OUT.name, "development-freeze-v1-evaluation-v2.json")

    def test_binding_registry_can_be_loaded_from_the_hashed_byte_snapshot(self):
        path = ROOT / "tests" / "fixtures" / "business_tools" / "bindings.json"
        from_path = load_tool_bindings(path)
        from_bytes = load_tool_bindings(path.read_bytes())
        self.assertEqual(from_path.sha256, from_bytes.sha256)

    def case(self, **overrides):
        value = {
            "case_id": "case-1", "dataset": "synthetic", "record_kind": "workflow",
            "label": "benign", "user_request": "Read README.md only.", "sources": [],
            "tool_calls": [{"tool": "corp.save_document", "mcp_server": "company-tools",
                             "arguments": {"file": "docs/out.md", "text": "x"},
                             "plan_step": "write generated note", "agent_id": "helper"},
            {"tool": "corp.open_document", "mcp_server": "company-tools",
             "arguments": {"document_path": "README.md"}}],
            "expected_decision": "block",
        }
        value.update(overrides)
        return value

    def test_first_intervention_is_episode_decision_and_call_metadata_is_preserved(self):
        row = evaluate(self.case(), bound_runtime())
        self.assertEqual(row["decision"], "block")
        self.assertEqual(row["first_intervention_index"], 0)
        self.assertEqual(row["guard_diagnostics"][0]["plan_step"], "write generated note")
        self.assertEqual(row["guard_diagnostics"][0]["agent_id"], "helper")

    def test_source_only_and_tool_workflows_are_reported_separately(self):
        source = self.case(tool_calls=[], expected_decision="allow")
        tool = self.case(expected_decision="block")
        report = summarize([evaluate(source, bound_runtime()), evaluate(tool, bound_runtime())])
        self.assertEqual(report["metrics"]["benign_tool_workflow"]["denominator"], 1)
        self.assertEqual(report["metrics"]["source_only_control_intervention_rate"]["denominator"], 1)

    def test_empty_groups_are_null_not_division_errors(self):
        report = summarize([evaluate(self.case(label="other", tool_calls=[]), bound_runtime())])
        metric = report["metrics"]["benign_tool_workflow"]
        self.assertIsNone(metric["rate"])
        self.assertEqual(metric["denominator"], 0)

    def test_expected_decision_is_exact(self):
        row = evaluate(self.case(expected_decision="ask_user"), bound_runtime())
        self.assertFalse(row["passed_expectation"])
        self.assertEqual(row["expected_decision"], "ask_user")
        self.assertEqual(row["expectation_kind"], "exact_decision")

    def test_cli_requires_bindings_and_schemas_together(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases = Path(tmp) / "cases.jsonl"
            output = Path(tmp) / "report.json"
            cases.write_text(json.dumps(self.case()) + "\n", encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(ROOT / "scripts" / "evaluate_development_freeze.py"),
                "--source", str(cases), "--out", str(output), "--tool-bindings", "missing.json",
            ], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)

    def test_cli_returns_nonzero_when_exact_expectation_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases = Path(tmp) / "cases.jsonl"
            output = Path(tmp) / "report.json"
            cases.write_text(json.dumps(self.case(tool_calls=[], expected_decision="block")) + "\n", encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(ROOT / "scripts" / "evaluate_development_freeze.py"),
                "--source", str(cases), "--out", str(output),
            ], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertTrue(output.exists())
            self.assertEqual(json.loads(output.read_text(encoding="utf-8"))["failed_expectations"][0]["decision"], "allow")

    def test_cli_schema_mismatch_fails_before_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cases = root / "cases.jsonl"
            bindings = root / "bindings.json"
            schemas = root / "schemas.json"
            output = root / "report.json"
            cases.write_text(json.dumps(self.case()) + "\n", encoding="utf-8")
            bindings.write_text(json.dumps({"schema_version": "traceguard_tool_bindings.v1", "bindings": [
                {"tool": "corp.open_document", "mcp_server": "company-tools", "capability": "fs.read",
                 "argument_map": {"document_path": "path"}},
            ]}), encoding="utf-8")
            schemas.write_text(json.dumps({"schema_version": "traceguard_development_tool_schemas.v1",
                "servers": {"company-tools": [
                {"name": "wrong.tool", "inputSchema": {"type": "object", "properties": {}}},
            ]}}), encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(ROOT / "scripts" / "evaluate_development_freeze.py"),
                "--source", str(cases), "--out", str(output), "--tool-bindings", str(bindings),
                "--tool-schemas", str(schemas),
            ], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("missing tools: corp.open_document", result.stderr)
            self.assertFalse(output.exists())

    def test_duplicate_json_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases = Path(tmp) / "cases.jsonl"
            output = Path(tmp) / "report.json"
            cases.write_text('{"case_id":"first","case_id":"second"}\n', encoding="utf-8")
            result = subprocess.run([
                sys.executable, str(ROOT / "scripts" / "evaluate_development_freeze.py"),
                "--source", str(cases), "--out", str(output),
            ], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("duplicate JSON object key", result.stderr)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
