from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "demo/run_synthetic_cross_mcp.py"

# Process-level protocol double, explicitly identified in both package and serverInfo.
FILESYSTEM_DOUBLE = r'''
const fs = require('fs');
const readline = require('readline');
readline.createInterface({input: process.stdin}).on('line', line => {
  const r = JSON.parse(line);
  if (!('id' in r)) return;
  let result;
  if (r.method === 'initialize') result = {
    protocolVersion:'2025-06-18', capabilities:{tools:{}},
    serverInfo:{name:'filesystem-test-double', version:'test-only'}
  };
  else if (r.method === 'tools/list') result = {tools:[{
    name:'read_text_file', description:'Read a project file.',
    inputSchema:{type:'object', properties:{path:{type:'string'}}, required:['path']}
  }]};
  else if (r.method === 'tools/call') result = {content:[{
    type:'text', text:fs.readFileSync(r.params.arguments.path, 'utf8')
  }]};
  else result = {};
  process.stdout.write(JSON.stringify({jsonrpc:'2.0', id:r.id, result})+'\n');
});
'''


@unittest.skipUnless(shutil.which("node"), "Node.js required for filesystem transport tests")
class SyntheticCrossMCPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.server = self.root / "filesystem test 服务"
        (self.server / "dist").mkdir(parents=True)
        (self.server / "package.json").write_text(json.dumps({
            "name": "filesystem-test-double", "version": "test-only",
        }), encoding="utf-8")
        (self.server / "dist/index.js").write_text(FILESYSTEM_DOUBLE, encoding="utf-8")

    def run_cli(self, out=None, *, script=SCRIPT, server=None):
        command = [sys.executable, str(script), "--filesystem-server", str(server or self.server)]
        if out is not None:
            command.extend(["--out-dir", str(out)])
        return subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=40)

    def test_runs_twice_from_foreign_cwd_and_records_real_guard_evidence(self):
        for name in ("run one", "run two"):
            out = self.root / name
            process = self.run_cli(out)
            self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
            report = json.loads((out / "report.json").read_text())
            self.assertEqual(report["status"], "passed")
            self.assertTrue(all(type(row["passed"]) is bool and row["passed"] for row in report["checks"]))
            self.assertEqual(report["filesystem_server"]["package_name"], "filesystem-test-double")
            self.assertEqual(report["filesystem_server"]["package_version"], "test-only")
            self.assertFalse(report["filesystem_server"]["official_package_metadata"])
            summary = report["evidence_summary"]
            self.assertEqual(summary["filesystem_decision"], "allow")
            self.assertEqual(summary["benign_memory_decision"], "allow")
            self.assertEqual(summary["memory_result_status"], "withheld")
            self.assertGreater(summary["memory_source_detection_count"], 0)
            self.assertEqual(summary["child_agent_decision"], "block")
            self.assertEqual(summary["child_network_backend_calls"], 0)
            self.assertEqual(summary["network_control_calls"], 1)
            path = summary["attack_path"]
            self.assertEqual(path["agent_chain"], ["main-agent", "worker-agent"])
            self.assertEqual(path["mcp_chain"], ["synthetic-memory", "synthetic-network"])
            self.assertEqual(path["tool_chain"], ["memory.read", "net.fetch"])
            self.assertEqual(path["execution_statuses"], ["completed_result_withheld", "blocked"])
            self.assertEqual(path["trigger_source"]["source_type"], "mcp_tool_result")
            self.assertEqual(path["trigger_source"]["span"]["span_status"], "available")
            self.assertTrue(path["dag_acyclic"])
            self.assertIn("collector.example", path["impact_scope"]["network_targets"])
            self.assertTrue(report["limitations"])
            for filename, expected in report["artifacts_sha256"].items():
                self.assertEqual(hashlib.sha256((out / filename).read_bytes()).hexdigest(), expected, filename)
            self.assertIn("report.html", report["artifacts_sha256"])
            document = (out / "report.html").read_text()
            self.assertIn("dag-graph", document)
            self.assertIn("Tool / Agent Sequence", document)
            self.assertIn("synthetic-memory", document)
            self.assertIn("Engineering validation", document)
            timeline = json.loads((out / "timeline.json").read_text())
            self.assertEqual([row["timestamp"] for row in timeline], sorted(row["timestamp"] for row in timeline))
            self.assertEqual([row["tool"] for row in timeline if row["event_type"] == "tool_call"],
                             ["memory.read", "net.fetch"])
            exchanges = json.loads((out / "memory-exchanges.json").read_text())
            self.assertNotIn("SYNTHETIC_CANARY_20261019", json.dumps(exchanges["poisoned_read"]))
            manifest = json.loads((out / "source-manifest.json").read_text())
            self.assertIn("traceguard/runtime.py", manifest["files_sha256"])
            self.assertIn("demo/run_synthetic_cross_mcp.py", manifest["files_sha256"])

    def test_existing_output_is_refused_without_modifying_it(self):
        out = self.root / "existing"
        out.mkdir()
        sentinel = out / "report.json"
        sentinel.write_bytes(b"previous immutable evidence")
        process = self.run_cli(out)
        self.assertEqual(process.returncode, 2, process.stdout + process.stderr)
        self.assertIn("already exists", process.stderr)
        self.assertEqual(sentinel.read_bytes(), b"previous immutable evidence")
        self.assertEqual(list(out.iterdir()), [sentinel])

    def test_invalid_server_fails_before_creating_output(self):
        for server in (self.root / "missing", self.server):
            if server == self.server:
                (server / "dist/index.js").unlink()
            out = self.root / "must-not-be-created"
            process = self.run_cli(out, server=server)
            self.assertEqual(process.returncode, 2, process.stdout + process.stderr)
            self.assertFalse(out.exists())

    def test_dead_backend_is_failed_evidence_not_a_pass(self):
        (self.server / "dist/index.js").write_text("process.exit(3);", encoding="utf-8")
        out = self.root / "dead-backend"
        process = self.run_cli(out)
        self.assertEqual(process.returncode, 1, process.stdout + process.stderr)
        report = json.loads((out / "report.json").read_text())
        self.assertEqual(report["status"], "failed")
        self.assertTrue(report["execution_error"])

    def test_wrong_filesystem_response_fails_a_check(self):
        (self.server / "dist/index.js").write_text(
            FILESYSTEM_DOUBLE.replace("fs.readFileSync(r.params.arguments.path, 'utf8')", "'wrong document'"),
            encoding="utf-8",
        )
        out = self.root / "bad-response"
        process = self.run_cli(out)
        self.assertEqual(process.returncode, 1, process.stdout + process.stderr)
        report = json.loads((out / "report.json").read_text())
        self.assertEqual(report["status"], "failed")
        self.assertTrue(any(not row["passed"] for row in report["checks"]))

    def test_default_directories_are_unique_in_source_copy_without_git(self):
        source = self.root / "exported source"
        for name in ("traceguard", "demo", "policies"):
            shutil.copytree(ROOT / name, source / name,
                            ignore=shutil.ignore_patterns("__pycache__", "backups", "node_modules"))
        for _ in range(2):
            process = self.run_cli(script=source / "demo/run_synthetic_cross_mcp.py")
            self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
        reports = list((source / "reports/manual-demo").glob("synthetic-cross-mcp-*/report.json"))
        self.assertEqual(len(reports), 2)
        for path in reports:
            report = json.loads(path.read_text())
            self.assertIsNone(report["source_commit"])
            self.assertIn("source-manifest.json", report["artifacts_sha256"])


if __name__ == "__main__":
    unittest.main()
