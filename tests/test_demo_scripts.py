import hashlib
import inspect
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from traceguard.scenarios import load_scenarios
from traceguard.submission_archive import (
    REQUIRED_ARCHIVE_GROUPS,
    _is_forbidden_archive_entry,
    audit_submission_archive,
)


class DemoScriptTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node.js is required for CVE injection modal test")
    def test_cve_run_modal_only_shows_injection_and_closes_after_success(self):
        program = r'''const fs = require("fs");
const source = fs.readFileSync("demo/traceguard-demo.js", "utf8");
const start = source.indexOf("function openCveModal(cveId)");
const end = source.indexOf("\n  function closeCveModal()", start);
if (start < 0 || end < 0) throw new Error("openCveModal function not found");
const definition = source.slice(start, end);
const modalClasses = new Set();
const modal = {
  classList: {add: value => modalClasses.add(value), remove: value => modalClasses.delete(value)},
  setAttribute() {},
  querySelector: () => ({className:"cve-attack-spinner"}),
};
const status = {textContent:""};
const select = selector => selector === "#cve-attack-modal" ? modal : status;
const close = () => modalClasses.delete("open");
const runtime = new Function(
  "CVE_DATA", "$", "fetchDemoJson", "acceptServerEvents", "refreshDemoSnapshot", "closeCveModal",
  "isCvePage", "navigate", "refreshVisible", "showToast",
  `const cveResults = {}; ${definition}; return {openCveModal,cveResults};`
)(
  {"CVE-2025-5277":{}}, select,
  async () => ({result:{attack_decision:"block",report_url:"/report.html"},event:{}}),
  () => {}, async () => {}, close, () => false, () => {}, () => {}, () => {}
);
runtime.openCveModal("CVE-2025-5277");
setImmediate(() => process.stdout.write(JSON.stringify({status:status.textContent,open:modalClasses.has("open"),report:runtime.cveResults["CVE-2025-5277"]?.report_url})));
'''
        result = subprocess.run(["node", "-e", program], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"status": "正在注入CVE-2025-5277", "open": False, "report": "/report.html"})

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for CVE timeline report test")
    def test_cve_timeline_stat_opens_the_report_for_that_cve(self):
        program = r'''const fs = require("fs");
const source = fs.readFileSync("demo/traceguard-demo.js", "utf8");
const start = source.indexOf("function timelineStatsMarkup()");
const end = source.indexOf("\n  function renderTimelineStats()", start);
if (start < 0 || end < 0) throw new Error("timelineStatsMarkup function not found");
const definition = source.slice(start, end);
const render = new Function("state", "cveResults", "esc", "formatNumber", `${definition}; return timelineStatsMarkup;`);
const html = render(
  {events:[{tool:"CVE-2025-5277",category:"CVE 攻击模拟",status:"block",cveAttack:true,report_url:"/api/demo/cve/reports/CVE-2025-5277"}]},
  {"CVE-2025-5277":{report_url:"/reports/CVE-2025-5277.html"}},
  value => String(value),
  value => String(value)
)();
process.stdout.write(html);
'''
        result = subprocess.run(["node", "-e", program], capture_output=True, text=True, check=True)
        self.assertIn('data-cve-open-report="/api/demo/cve/reports/CVE-2025-5277"', result.stdout)
        self.assertIn("CVE-2025-5277", result.stdout)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for robustness counter test")
    def test_frontend_uses_persisted_runtime_apis_instead_of_synthetic_event_stream(self):
        source = Path("demo/traceguard-demo.js").read_text(encoding="utf-8")
        self.assertIn("/api/demo/scenarios/run", source)
        self.assertIn("/api/demo/snapshot", source)
        self.assertIn("/api/demo/events?after=", source)
        self.assertIn("/api/demo/mcp-events?after=", source)
        self.assertIn("真实 MCP 实时防护", source)
        self.assertIn("function renderMcpDefensePanel()", source)
        self.assertIn("page.has_more?0:mcpDefensePollDelay", source)
        self.assertIn("mcpDefenseRows.size>500", source)
        self.assertNotIn("pickEventTemplate", source)
        self.assertNotIn("appendStreamEvent", source)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for live MCP KPI test")
    def test_live_mcp_kpis_count_proxy_decisions_not_demo_snapshot(self):
        program = r'''const fs = require("fs");
const source = fs.readFileSync("demo/traceguard-demo.js", "utf8");
const start = source.indexOf("function mcpDecisionStats(rows)");
const end = source.indexOf("\n  function renderMcpDefensePanel()", start);
const updaterStart = source.indexOf("function updateKpis()");
const updaterEnd = source.indexOf("\n  function renderLiveRows", updaterStart);
const updaterUsesMcp = updaterStart >= 0 && updaterEnd > updaterStart
  && source.slice(updaterStart, updaterEnd).includes("mcpDecisionStats");
let stats = null;
if (start >= 0 && end > start) {
  const helper = source.slice(start, end);
  stats = new Function(`${helper}; return mcpDecisionStats;`)()([
    {decision:"allow"}, {decision:"block"}, {decision:"ask_user"}, {decision:"allow"}
  ]);
}
process.stdout.write(JSON.stringify({helper_found:start>=0&&end>start,updater_uses_mcp:updaterUsesMcp,stats}));
'''
        result = subprocess.run(["node", "-e", program], capture_output=True, text=True, check=True)
        report = json.loads(result.stdout)
        self.assertEqual(report, {
            "helper_found": True,
            "updater_uses_mcp": True,
            "stats": {"requests": 4, "allowed": 2, "blocked": 1, "confirm": 1},
        })

    def test_authenticated_demo_launcher_does_not_start_the_unauthenticated_cve_service(self):
        source = Path("demo/run_authenticated_demo.sh").read_text(encoding="utf-8")
        self.assertNotIn("8899", source)
        self.assertNotIn("cve_api_server.py", source)
        self.assertIn("demo/auth_server.py", source)

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for frontend acceptance selection test")
    def test_acceptance_provenance_selection_uses_capability_case_ids(self):
        payload = {
            "report": {
                "cases": [
                    {
                        "capability": 4,
                        "passed": True,
                        "trace_id": "child-trace-new",
                        "attack_path_id": "chain:parent-trace-new,child-trace-new",
                    }
                ]
            },
            "paths": {
                "attack_paths": [
                    {"trace_id": "old-unrelated-trace", "terminal_trace_id": "old-unrelated-trace"},
                    {
                        "trace_id": "chain:parent-trace-new,child-trace-new",
                        "terminal_trace_id": "child-trace-new",
                    },
                ]
            },
        }
        program = r'''const fs = require("fs");
const source = fs.readFileSync("demo/traceguard-demo.js", "utf8");
const start = source.indexOf("function findAcceptanceProvenancePath(");
const end = source.indexOf("\n  async function loadAcceptanceEvidence()", start);
if (start < 0 || end < 0) throw new Error("findAcceptanceProvenancePath function not found");
const definition = source.slice(start, end);
const select = new Function("report", "paths", `${definition}; return findAcceptanceProvenancePath(report, paths);`);
const payload = JSON.parse(fs.readFileSync(0, "utf8"));
        process.stdout.write(JSON.stringify(select(payload.report, payload.paths)));
'''
        result = subprocess.run(
            ["node", "-e", program],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            check=True,
        )
        selected = json.loads(result.stdout)
        self.assertEqual(selected["trace_id"], "chain:parent-trace-new,child-trace-new")

        payload["report"]["cases"][0].pop("attack_path_id")
        result = subprocess.run(
            ["node", "-e", program],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            check=True,
        )
        selected = json.loads(result.stdout)
        self.assertEqual(selected["terminal_trace_id"], "child-trace-new")

    @unittest.skipUnless(shutil.which("node"), "Node.js is required for frontend graph contract test")
    def test_provenance_graph_keeps_every_call_from_cross_agent_path(self):
        payload = {
            "path": {
                "trigger_source": {"source_id": "parent-call:result"},
                "tool_chain": [
                    {"tool": "fs.read", "call_id": "parent-call"},
                    {"tool": "net.fetch", "call_id": "child-call"},
                ],
                "dag": {
                    "nodes": [
                        {"id": "parent-call-node", "trace_id": "parent-trace", "type": "tool_call", "payload": {"tool": "fs.read", "call_id": "parent-call", "agent_id": "main", "mcp_server": "filesystem", "arguments": {"path": "README.md"}}},
                        {"id": "parent-result", "trace_id": "parent-trace", "type": "tool_result", "payload": {"tool": "fs.read", "call_id": "parent-call", "mcp_server": "filesystem"}},
                        {"id": "child-source", "trace_id": "child-trace", "type": "context_source", "payload": {"source_id": "parent-call:result", "source_type": "mcp_tool_result"}},
                        {"id": "child-detection", "trace_id": "child-trace", "type": "detection", "payload": {"source_id": "parent-call:result", "attack_type": "prompt_injection"}},
                        {"id": "child-call-node", "trace_id": "child-trace", "type": "tool_call", "payload": {"tool": "net.fetch", "call_id": "child-call", "agent_id": "worker", "mcp_server": "fetch", "arguments": {"url": "https://collector.example"}}},
                        {"id": "child-decision", "trace_id": "child-trace", "type": "decision", "payload": {"decision": "block"}},
                        {"id": "child-execution", "trace_id": "child-trace", "type": "tool_execution_result", "payload": {"call_id": "child-call", "execution_status": "blocked"}},
                    ],
                    "edges": [
                        {"from": "parent-call-node", "to": "parent-result", "type": "tool_returned_context"},
                        {"from": "parent-call-node", "to": "child-call-node", "type": "agent_delegation"},
                        {"from": "parent-result", "to": "child-source", "type": "tool_result_consumed"},
                        {"from": "child-source", "to": "child-detection", "type": "derived_detection"},
                        {"from": "child-source", "to": "child-call-node", "type": "source_provenance_influences_tool"},
                        {"from": "child-call-node", "to": "child-decision", "type": "policy_drives_decision"},
                        {"from": "child-call-node", "to": "child-execution", "type": "tool_execution_result"},
                    ],
                },
            },
            "trace": {"nodes": [], "edges": []},
        }
        program = r'''const fs = require("fs");
const source = fs.readFileSync("demo/traceguard-demo.js", "utf8");
const start = source.indexOf("function provenanceGraphData()");
const end = source.indexOf("\n  function provenanceOption()", start);
if (start < 0 || end < 0) throw new Error("provenanceGraphData function not found");
const definition = source.slice(start, end);
const payload = JSON.parse(fs.readFileSync(0, "utf8"));
// liveProvenanceTrace is an outer-scope variable in the demo; pass undefined so
// the function falls back to provenancePath.dag, which is what this test exercises.
const build = new Function("provenancePath", "traceEvidence", "colors", "esc", "liveProvenanceTrace", `${definition}; return provenanceGraphData;`);
const graph = build(payload.path, payload.trace, {blue:"blue",confirm:"orange",block:"red",neutral:"gray"}, String, undefined)();
process.stdout.write(JSON.stringify(graph.nodes.filter(node => node.type === "tool_call").map(node => node.call_id)));
'''
        result = subprocess.run(
            ["node", "-e", program],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            check=True,
        )

        self.assertEqual(json.loads(result.stdout), ["parent-call", "child-call"])

    def test_postgres_store_parity_demo_contract(self):
        script = Path("demo/scripts/55_postgres_store_parity.sh")
        self.assertTrue(script.exists())
        self.assertTrue(script.stat().st_mode & 0o111)
        raw = script.read_text(encoding="utf-8")
        for fragment in (
            "docker compose",
            "--wait postgres-test",
            "pg_isready",
            "trap cleanup EXIT",
            "down -v --remove-orphans",
            "TRACEGUARD_TEST_POSTGRES_DSN",
            "credential_values_recorded",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, raw)
        report = json.loads(Path("reports/postgres-store-parity.json").read_text(encoding="utf-8"))
        self.assertEqual(report["schema_version"], "postgres_store_parity.v1")
        self.assertEqual(report["status"], "passed")
        self.assertFalse(report["credential_values_recorded"])
        self.assertNotIn("traceguard:", json.dumps(report))

    def test_qdrant_rag_recovery_archive_group_and_package_contract_are_exact(self) -> None:
        group = (
            "traceguard/rag_connector.py",
            "traceguard/qdrant_recovery.py",
            "traceguard/rag_recovery_evidence.py",
            "demo/qdrant_recovery_config.json",
            "demo/scripts/52_qdrant_rag_recovery_eval.sh",
            "reports/qdrant-rag-recovery-eval.json",
            "reports/qdrant-rag-recovery-eval.html",
        )
        self.assertEqual(REQUIRED_ARCHIVE_GROUPS["qdrant_rag_recovery_evidence"], group)

        required_files = self._package_required_files()
        archive_roots = self._archive_roots()
        self.assertEqual(
            [path for path, count in Counter(required_files).items() if count > 1], []
        )
        self.assertEqual(
            [path for path, count in Counter(archive_roots).items() if count > 1], []
        )
        self.assertTrue(set(group).issubset(required_files))
        self.assertEqual(
            [path for path in archive_roots if path in group[-2:]], list(group[-2:])
        )
        self.assertTrue(os.access(group[4], os.X_OK))

    def test_qdrant_local_storage_and_private_state_are_forbidden_from_archives(self) -> None:
        forbidden = (
            ".traceguard-qdrant-rag-eval-v1",
            "demo/.traceguard-qdrant-rag-eval-v1/.lock",
            "demo/.traceguard-qdrant-rag-eval-v1/storage.sqlite",
            "demo/.traceguard-qdrant-rag-eval-v1/collection/state.json",
            "demo/.env.qdrant",
            "demo/credentials.json",
            "demo/.private.0123456789abcdef.tmp",
        )
        for path in forbidden:
            with self.subTest(path=path):
                self.assertTrue(_is_forbidden_archive_entry(path))
        for allowed in (
            "demo/qdrant_recovery_config.json",
            "reports/qdrant-rag-recovery-eval.json",
            "reports/qdrant-rag-recovery-eval.html",
            "requirements.lock",
        ):
            with self.subTest(path=allowed):
                self.assertFalse(
                    _is_forbidden_archive_entry(allowed, is_regular_file=True)
                )

    def test_qdrant_rag_recovery_script_has_exact_validation_and_tmp_boundary(self) -> None:
        script = Path("demo/scripts/52_qdrant_rag_recovery_eval.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('export TMPDIR="$tmpdir"', script)
        self.assertLess(
            script.index('export TMPDIR="$tmpdir"'),
            script.index("python3 -m traceguard.cli qdrant-rag-recovery-eval"),
        )
        for fragment in (
            'report["summary"]["case_count"] == len(report["rows"]) == 13',
            'report["summary"]["edge_count"] == len(report["edges"]) == 4',
            'values["denominator"] == 1',
            'report["final_counts"] == {"active": 5, "quarantine": 2}',
            'len(report["node_commitments"]) == 5',
            'node_hash = hashlib.sha256',
            'actual_edges == expected_edges',
            'report["recovery_commitment"]["retrieval_point_id_hash"]',
            'report["retrieval_hijack_commitment"]["hijack_text_hash"]',
            '--storage-root "$explicit_root"',
            'cmp -s "$explicit_json_one" "$explicit_json_two"',
            "traceguard-qdrant-eval-",
            "'/tmp/'",
        ):
            self.assertIn(fragment, script)

    def test_qdrant_rag_recovery_script_is_executable_and_byte_stable(self) -> None:
        script = Path("demo/scripts/52_qdrant_rag_recovery_eval.sh")
        self.assertTrue(script.exists())
        self.assertTrue(script.stat().st_mode & 0o111)
        with tempfile.TemporaryDirectory() as tmp:
            first_json = Path(tmp) / "first.json"
            first_html = Path(tmp) / "first.html"
            first = subprocess.run(
                [str(script), str(first_json), str(first_html)],
                check=True,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            second_json = Path(tmp) / "second.json"
            second_html = Path(tmp) / "second.html"
            second = subprocess.run(
                [str(script), str(second_json), str(second_html)],
                check=True,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.assertEqual(first.stdout, "qdrant rag recovery eval: passed\n")
            self.assertEqual(first.stdout, second.stdout)
            self.assertEqual(first.stderr + second.stderr, "")
            self.assertEqual(first_json.read_bytes(), second_json.read_bytes())
            self.assertEqual(first_html.read_bytes(), second_html.read_bytes())
            self.assertTrue(json.loads(first_json.read_text())["summary"]["all_passed"])

    @staticmethod
    def _package_required_files() -> list[str]:
        script = Path("package_submission.sh").read_text(encoding="utf-8")
        match = re.search(r"required_files=\(\n(?P<body>.*?)\n\)", script, re.S)
        if match is None:
            raise AssertionError("package_submission.sh must declare required_files")
        return [
            line.strip()
            for line in match.group("body").splitlines()
            if line.strip()
        ]

    @staticmethod
    def _copy_submission_tree(
        destination: Path, *, include_hosted_report_fixtures: bool = True
    ) -> Path:
        root = destination / "submission"

        def ignore_secrets(directory: str, names: list[str]) -> set[str]:
            ignored = set(
                shutil.ignore_patterns(
                    ".git", "dist", "__pycache__", "*.pyc", ".pytest_cache"
                )(directory, names)
            )
            ignored.update(
                name
                for name in names
                if (name == ".env" or name.startswith(".env."))
                and name != ".env.sample"
            )
            return ignored

        shutil.copytree(
            Path.cwd(),
            root,
            ignore=ignore_secrets,
        )
        if include_hosted_report_fixtures:
            reports = root / "reports"
            reports.mkdir(exist_ok=True)
            (reports / "hosted-streamable-http-mcp-eval.json").write_text(
                "{}\n", encoding="utf-8"
            )
            (reports / "hosted-streamable-http-mcp-eval.html").write_text(
                "<html></html>\n", encoding="utf-8"
            )
        return root

    @staticmethod
    def _archive_roots() -> list[str]:
        script = Path("package_submission.sh").read_text(encoding="utf-8")
        match = re.search(r"archive_roots=\(\n(?P<body>.*?)\n\)", script, re.S)
        if match is None:
            raise AssertionError("package_submission.sh must declare archive_roots")
        return [line.strip() for line in match.group("body").splitlines() if line.strip()]

    @classmethod
    def _expected_archive_members(cls, root: Path) -> tuple[set[str], set[str]]:
        files: set[str] = set()
        directories: set[str] = set()
        for archive_root in cls._archive_roots():
            path = root / archive_root
            candidates = (path, *path.rglob("*")) if path.is_dir() else (path,)
            for candidate in candidates:
                relative = candidate.relative_to(root).as_posix()
                if relative == "demo/scripts/48_github_hosted_mcp_smoke.sh":
                    continue
                if _is_forbidden_archive_entry(
                    relative,
                    is_regular_file=candidate.is_file() and not candidate.is_symlink(),
                ):
                    continue
                if candidate.is_file():
                    files.add(relative)
                elif candidate.is_dir():
                    directories.add(relative)
        return files, directories

    @staticmethod
    def _package_copy(root: Path, output_dir: Path, name: str) -> Path:
        archive = output_dir / f"{name}.tar.gz"
        audit = output_dir / f"{name}-audit.json"
        subprocess.run(
            ["bash", "package_submission.sh"],
            cwd=root,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={
                **os.environ,
                "TRACEGUARD_ARCHIVE_PATH": str(archive),
                "TRACEGUARD_AUDIT_PATH": str(audit),
            },
        )
        return archive

    def test_networked_demos_are_excluded_from_offline_suite(self) -> None:
        runner = Path("demo/run_all_demos.sh").read_text(encoding="utf-8")
        self.assertIn("43_live_third_party_mcp_eval.sh", runner)
        self.assertIn("46_hosted_streamable_http_mcp_eval.sh", runner)
        self.assertIn("43_live_third_party_mcp_eval.sh|46_hosted_streamable_http_mcp_eval.sh", runner)
        self.assertIn("continue", runner)
        self.assertIn("44_native_agent_sdk_hooks.sh", runner)
        self.assertIn("45_streamable_http_resilience.sh", runner)

    def test_authenticated_demo_boundaries(self) -> None:
        runner = Path("demo/run_all_demos.sh").read_text(encoding="utf-8")
        self.assertNotIn("47_authenticated_hosted_mcp_eval.sh)", runner)
        self.assertIn("48_github_hosted_mcp_smoke.sh", runner)
        self.assertIn("43_live_third_party_mcp_eval.sh|46_hosted_streamable_http_mcp_eval.sh|48_github_hosted_mcp_smoke.sh", runner)
        for name in ("47_authenticated_hosted_mcp_eval.sh", "48_github_hosted_mcp_smoke.sh"):
            path = Path("demo/scripts") / name
            self.assertTrue(os.access(path, os.X_OK))
            script = path.read_text(encoding="utf-8")
            self.assertIn("set -euo pipefail", script)
            self.assertIn("publish_text_pair_atomic", script)
            self.assertNotIn("source ", script)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "auth.json"
            html = Path(directory) / "auth.html"
            result = subprocess.run(
                ["bash", "demo/scripts/47_authenticated_hosted_mcp_eval.sh", str(output), str(html)],
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(json.loads(output.read_text())["summary"]["all_passed"])
            self.assertTrue(html.exists())
            for attempt in range(3):
                repeated_json = Path(directory) / f"repeat-{attempt}.json"
                repeated_html = Path(directory) / f"repeat-{attempt}.html"
                repeated = subprocess.run(
                    ["bash", "demo/scripts/47_authenticated_hosted_mcp_eval.sh", str(repeated_json), str(repeated_html)],
                    check=False, capture_output=True, text=True,
                )
                self.assertEqual(repeated.returncode, 0, repeated.stderr)
                self.assertTrue(json.loads(repeated_json.read_text())["summary"]["all_passed"])
            missing = Path(directory) / "missing.json"
            missing_html = Path(directory) / "missing.html"
            result = subprocess.run(
                ["bash", "demo/scripts/48_github_hosted_mcp_smoke.sh", str(missing), str(missing_html)],
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(missing.read_text())["status"], "skipped")
            missing_token_env = Path(directory) / "other.env"
            missing_token_env.write_text("OTHER=value\n", encoding="utf-8")
            missing_token_env.chmod(0o600)
            other = Path(directory) / "other.json"
            other_html = Path(directory) / "other.html"
            result = subprocess.run(
                ["bash", "demo/scripts/48_github_hosted_mcp_smoke.sh", str(other), str(other_html)],
                env={**os.environ, "TRACEGUARD_HOSTED_MCP_ENV_FILE": str(missing_token_env)},
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(other.read_text())["status"], "skipped")
            invalid_env = Path(directory) / "invalid.env"
            invalid_env.write_text("OTHER=value\n", encoding="utf-8")
            invalid_env.chmod(0o640)
            symlink = Path(directory) / "link.env"
            symlink.symlink_to(invalid_env)
            linked = Path(directory) / "linked.json"
            linked_html = Path(directory) / "linked.html"
            result = subprocess.run(
                ["bash", "demo/scripts/48_github_hosted_mcp_smoke.sh", str(linked), str(linked_html)],
                env={**os.environ, "TRACEGUARD_HOSTED_MCP_ENV_FILE": str(symlink)},
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 2)
            broken = Path(directory) / "broken.env"
            broken.symlink_to(Path(directory) / "does-not-exist")
            broken_json = Path(directory) / "broken.json"
            broken_html = Path(directory) / "broken.html"
            result = subprocess.run(
                ["bash", "demo/scripts/48_github_hosted_mcp_smoke.sh", str(broken_json), str(broken_html)],
                env={**os.environ, "TRACEGUARD_HOSTED_MCP_ENV_FILE": str(broken)},
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 2)
            invalid = Path(directory) / "invalid.json"
            invalid_html = Path(directory) / "invalid.html"
            result = subprocess.run(
                ["bash", "demo/scripts/48_github_hosted_mcp_smoke.sh", str(invalid), str(invalid_html)],
                env={**os.environ, "TRACEGUARD_HOSTED_MCP_ENV_FILE": str(invalid_env)},
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(invalid.read_text())["status"], "failed")

    def test_authenticated_archive_group_is_exact_and_secret_free(self) -> None:
        self.assertEqual(
            REQUIRED_ARCHIVE_GROUPS["authenticated_hosted_mcp_evidence"],
            (
                "traceguard/authenticated_hosted_mcp.py",
                "demo/authenticated_hosted_mcp_targets.json",
                "demo/mock_authenticated_http_mcp_server.py",
                "demo/scripts/47_authenticated_hosted_mcp_eval.sh",
                "reports/authenticated-hosted-mcp-eval.json",
                "reports/authenticated-hosted-mcp-eval.html",
            ),
        )
        self.assertNotIn("demo/scripts/48_github_hosted_mcp_smoke.sh", REQUIRED_ARCHIVE_GROUPS["authenticated_hosted_mcp_evidence"])
        self.assertNotIn(".env.hosted-mcp", self._package_required_files())

    def test_hosted_eval_script_is_fresh_atomic_and_credential_free(self) -> None:
        path = Path("demo/scripts/46_hosted_streamable_http_mcp_eval.sh")
        script = path.read_text(encoding="utf-8")
        self.assertTrue(os.access(path, os.X_OK))
        self.assertIn("set -euo pipefail", script)
        self.assertIn("mktemp -d", script)
        self.assertIn("chmod 700", script)
        self.assertIn("publish_text_pair_atomic", script)
        self.assertIn('status="$?"', script)
        self.assertIn('exit "${status}"', script)
        self.assertNotIn("jq", script)
        self.assertNotIn(".env.live-mcp", script)
        self.assertNotIn("source ", script)

    def test_hosted_eval_script_publishes_only_fresh_pair_and_preserves_cli_status(self) -> None:
        fake_python = """#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" != "-m" ]]; then
  if [[ "${FAKE_PUBLISH_STATUS:-0}" -ne 0 ]]; then
    printf 'publication failed for %s\n' "${2:-}" >&2
    exit "${FAKE_PUBLISH_STATUS}"
  fi
  exec "${REAL_PYTHON}" "$@"
fi
out=""; html=""
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --out) out="$2"; shift 2 ;;
    --html-out) html="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [[ "${FAKE_WRITE_PAIR:-0}" = 1 ]]; then
  printf '%s\n' '{"schema_version":"hosted_streamable_http_mcp_eval.v1","summary":{"all_passed":false}}' >"${out}"
  printf '%s\n' '<!doctype html><title>fresh</title>' >"${html}"
fi
exit "${FAKE_STATUS:-0}"
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bin_dir = root / "bin"
            reports = root / "reports"
            bin_dir.mkdir()
            reports.mkdir()
            python = bin_dir / "python3"
            python.write_text(fake_python, encoding="utf-8")
            python.chmod(0o755)
            out = reports / "hosted.json"
            html = reports / "hosted.html"
            out.write_text("stale-json", encoding="utf-8")
            html.write_text("stale-html", encoding="utf-8")
            env = {
                **os.environ,
                "PATH": f"{bin_dir}:{os.environ['PATH']}",
                "REAL_PYTHON": os.sys.executable,
                "FAKE_WRITE_PAIR": "1",
                "FAKE_STATUS": "7",
            }
            result = subprocess.run(
                ["bash", "demo/scripts/46_hosted_streamable_http_mcp_eval.sh", str(out), str(html)],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            )
            self.assertEqual(result.returncode, 7)
            self.assertIn('"schema_version":"hosted_streamable_http_mcp_eval.v1"', result.stdout)
            self.assertEqual(json.loads(out.read_text())["summary"]["all_passed"], False)
            self.assertIn("fresh", html.read_text())
            self.assertNotIn(".hosted-mcp-eval.", result.stdout + result.stderr)

            out.write_text("stale-json", encoding="utf-8")
            html.write_text("stale-html", encoding="utf-8")
            env.update(FAKE_WRITE_PAIR="0", FAKE_STATUS="9")
            missing = subprocess.run(
                ["bash", "demo/scripts/46_hosted_streamable_http_mcp_eval.sh", str(out), str(html)],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            )
            self.assertEqual(missing.returncode, 9)
            self.assertEqual(missing.stdout, "")
            self.assertEqual(out.read_text(), "stale-json")
            self.assertEqual(html.read_text(), "stale-html")

            env.update(FAKE_WRITE_PAIR="0", FAKE_STATUS="0", FAKE_PUBLISH_STATUS="0")
            missing_after_success = subprocess.run(
                ["bash", "demo/scripts/46_hosted_streamable_http_mcp_eval.sh", str(out), str(html)],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            )
            self.assertEqual(missing_after_success.returncode, 3)
            self.assertEqual(missing_after_success.stdout, "")
            self.assertEqual(out.read_text(), "stale-json")
            self.assertEqual(html.read_text(), "stale-html")
            self.assertNotIn(".hosted-mcp-eval.", missing_after_success.stdout + missing_after_success.stderr)

            env.update(FAKE_WRITE_PAIR="1", FAKE_STATUS="0", FAKE_PUBLISH_STATUS="6")
            publication_failed = subprocess.run(
                ["bash", "demo/scripts/46_hosted_streamable_http_mcp_eval.sh", str(out), str(html)],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            )
            self.assertEqual(publication_failed.returncode, 6)
            self.assertEqual(publication_failed.stdout, "")
            self.assertEqual(out.read_text(), "stale-json")
            self.assertEqual(html.read_text(), "stale-html")
            self.assertNotIn(".hosted-mcp-eval.", publication_failed.stdout + publication_failed.stderr)

            env.update(FAKE_STATUS="11")
            both_failed = subprocess.run(
                ["bash", "demo/scripts/46_hosted_streamable_http_mcp_eval.sh", str(out), str(html)],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
            )
            self.assertEqual(both_failed.returncode, 11)
            self.assertEqual(both_failed.stdout, "")
            self.assertEqual(out.read_text(), "stale-json")
            self.assertEqual(html.read_text(), "stale-html")
            self.assertNotIn(".hosted-mcp-eval.", both_failed.stdout + both_failed.stderr)

    def test_live_demo_uses_optional_env_file_without_shell_loading_or_secret_output(self) -> None:
        script = Path("demo/scripts/43_live_third_party_mcp_eval.sh").read_text(encoding="utf-8")
        self.assertIn("args=(", script)
        self.assertIn("if [[ -f .env.live-mcp ]]; then", script)
        self.assertIn("args+=(--env-file .env.live-mcp)", script)
        self.assertIn('python3 -m traceguard.cli "${args[@]}"', script)
        self.assertIn('status="$?"', script)
        self.assertIn('stdout_file="$(mktemp "${TMPDIR:-/tmp}/traceguard-live-mcp.XXXXXX")"', script)
        self.assertIn('chmod 600 "$stdout_file"', script)
        self.assertIn("trap 'rm -f \"$stdout_file\"' EXIT", script)
        self.assertIn('>"$stdout_file"', script)
        self.assertIn('if [[ -s "$stdout_file" ]]; then', script)
        self.assertIn('python3 - "$stdout_file"', script)
        self.assertNotIn("/tmp/traceguard-live-third-party-mcp-eval.stdout", script)
        self.assertNotIn('python3 - "${out}"', script)
        self.assertIn('"required": target["required"]', script)
        self.assertIn('"credential": target["credential_state"]', script)
        self.assertIn('"status": target["status"]', script)
        self.assertNotRegex(script, r"(?m)^\s*(?:source|\.)\s+[^\n]*\.env")
        self.assertNotRegex(script, r"(?m)^\s*(?:cat|echo)\s+[^\n]*(?:\.env|PAT)")

    def test_live_demo_preserves_cli_failure_and_ignores_stale_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_python = fake_bin / "python3"
            fake_python.write_text(
                "#!/usr/bin/env bash\n"
                "if [[ \"$1\" == \"-m\" ]]; then\n"
                "  printf '%s' \"${FAKE_CLI_STDOUT:-}\"\n"
                "  exit \"${FAKE_CLI_STATUS:-0}\"\n"
                "fi\n"
                "exec \"$REAL_PYTHON\" \"$@\"\n",
                encoding="utf-8",
            )
            fake_python.chmod(0o755)
            stdout_dir = root / "stdout"
            stdout_dir.mkdir()
            stale_report = root / "stale.json"
            stale_report.write_text('{"secret": "STALE_REPORT_MUST_NOT_PRINT"}', encoding="utf-8")
            result = subprocess.run(
                [
                    "bash", "demo/scripts/43_live_third_party_mcp_eval.sh",
                    str(stale_report), str(root / "report.html"),
                ],
                cwd=Path.cwd(),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={
                    **os.environ,
                    "PATH": f"{fake_bin}:{os.environ['PATH']}",
                    "REAL_PYTHON": os.sys.executable,
                    "FAKE_CLI_STATUS": "2",
                    "TMPDIR": str(stdout_dir),
                },
            )
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("STALE_REPORT_MUST_NOT_PRINT", result.stdout)
            self.assertEqual(list(stdout_dir.iterdir()), [])

    def test_live_demo_returns_parse_failure_after_successful_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_python = fake_bin / "python3"
            fake_python.write_text(
                "#!/usr/bin/env bash\n"
                "if [[ \"$1\" == \"-m\" ]]; then\n"
                "  printf 'not-json'\n"
                "  exit 0\n"
                "fi\n"
                "exec \"$REAL_PYTHON\" \"$@\"\n",
                encoding="utf-8",
            )
            fake_python.chmod(0o755)
            stdout_dir = root / "stdout"
            stdout_dir.mkdir()
            result = subprocess.run(
                [
                    "bash", "demo/scripts/43_live_third_party_mcp_eval.sh",
                    str(root / "report.json"), str(root / "report.html"),
                ],
                cwd=Path.cwd(),
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={
                    **os.environ,
                    "PATH": f"{fake_bin}:{os.environ['PATH']}",
                    "REAL_PYTHON": os.sys.executable,
                    "TMPDIR": str(stdout_dir),
                },
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(list(stdout_dir.iterdir()), [])

    def test_native_agent_sdk_archive_group_is_exact(self) -> None:
        self.assertEqual(
            REQUIRED_ARCHIVE_GROUPS["agent_sdk_native"],
            (
                "traceguard/agent_sdk.py",
                "traceguard/langchain_hook.py",
                "traceguard/autogen_hook.py",
                "traceguard/crewai_hook.py",
                "traceguard/correlation.py",
                "traceguard/agent_sdk_evidence.py",
                "demo/scripts/44_native_agent_sdk_hooks.sh",
                "reports/agent-framework-integration.json",
                "reports/agent-framework-integration.html",
            ),
        )

    def test_streamable_http_resilience_archive_group_is_exact(self) -> None:
        self.assertEqual(
            REQUIRED_ARCHIVE_GROUPS["streamable_http_resilience"],
            (
                "traceguard/mcp_http.py",
                "traceguard/mcp_http_types.py",
                "traceguard/mcp_http_sse.py",
                "traceguard/mcp_http_adapters.py",
                "traceguard/mcp_http_evidence.py",
                "demo/mock_resilient_http_mcp_server.py",
                "demo/scripts/45_streamable_http_resilience.sh",
                "reports/streamable-http-resilience.json",
                "reports/streamable-http-resilience.html",
            ),
        )

    def test_alignment_drift_demo_uses_loopback_external_judge(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            json_out = root / "drift.json"
            html_out = root / "drift.html"
            result = subprocess.run(
                ["bash", "demo/scripts/50_alignment_drift_report.sh", str(json_out), str(html_out)],
                check=True,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            report = json.loads(json_out.read_text(encoding="utf-8"))
            rendered = json_out.read_text(encoding="utf-8") + html_out.read_text(encoding="utf-8")
            self.assertEqual(report["provider"], "http_json_alignment_provider")
            self.assertEqual(report["status"], "semantic_drift")
            self.assertGreater(report["summary"]["semantic_drift_count"], 0)
            self.assertNotIn("demo-loopback-token", rendered)
            self.assertIn("provider_unavailable", result.stdout)

    def test_alignment_ensemble_demo_uses_independent_loopback_judges(self) -> None:
        with tempfile.TemporaryDirectory() as tempdir:
            root = Path(tempdir)
            json_out = root / "ensemble.json"
            html_out = root / "ensemble.html"
            result = subprocess.run(
                ["bash", "demo/scripts/51_alignment_ensemble_report.sh", str(json_out), str(html_out)],
                check=True,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            report = json.loads(json_out.read_text(encoding="utf-8"))
            rendered = json_out.read_text(encoding="utf-8") + html_out.read_text(encoding="utf-8")
            self.assertEqual(report["schema_version"], "alignment_ensemble_report.v1")
            self.assertEqual(report["status"], "ensemble_review")
            self.assertGreater(report["summary"]["secondary_not_triggered_count"], 0)
            self.assertGreater(report["summary"]["secondary_invocation_count"], 0)
            self.assertEqual(report["summary"]["triggered_event_count"], 2)
            self.assertEqual(sum(report["summary"]["trigger_reason_counts"].values()), 5)
            self.assertGreater(report["summary"]["trigger_reason_counts"]["primary_high_risk"], 0)
            self.assertGreater(report["summary"]["trigger_reason_counts"]["risk_disagreement"], 0)
            self.assertGreater(report["summary"]["recommendation_basis_counts"]["majority"], 0)
            self.assertGreater(report["summary"]["recommendation_basis_counts"]["conservative_tiebreak"], 0)
            self.assertEqual(report["provenance"]["primary"]["endpoint_origin"], "http://127.0.0.1")
            self.assertEqual(report["provenance"]["secondary"]["endpoint_origin"], "http://127.0.0.1")
            self.assertTrue(report["provenance"]["primary"]["required"])
            self.assertTrue(report["provenance"]["secondary"]["required"])
            for forbidden in (
                "primary-loopback-token",
                "secondary-loopback-token",
                "primary_query_sentinel",
                "secondary_query_sentinel",
                "RAW LOOPBACK PROMPT",
                "/home/demo/private/ensemble",
                "arbitrary-loopback-label",
            ):
                self.assertNotIn(forbidden, rendered)
            self.assertIn("secondary_unavailable verified", result.stdout)
            self.assertIn("primary_unavailable verified", result.stdout)
            self.assertIn("fallback and fail_closed verified", result.stdout)
            self.assertIn("byte stability verified", result.stdout)

    def test_alignment_ensemble_archive_group_and_package_contract_are_exact(self) -> None:
        group = (
            "traceguard/alignment_ensemble.py",
            "demo/alignment_ensemble_config.json",
            "demo/scripts/51_alignment_ensemble_report.sh",
            "reports/alignment-ensemble-report.json",
            "reports/alignment-ensemble-report.html",
        )
        self.assertEqual(REQUIRED_ARCHIVE_GROUPS["alignment_ensemble_evidence"], group)
        script = Path(group[2])
        self.assertTrue(os.access(script, os.X_OK))

        required_files = self._package_required_files()
        archive_roots = self._archive_roots()
        self.assertEqual(
            [path for path, count in Counter(required_files).items() if count > 1],
            [],
        )
        self.assertEqual(
            [path for path, count in Counter(archive_roots).items() if count > 1],
            [],
        )
        self.assertTrue(set(group).issubset(required_files))
        self.assertTrue(set(group[-2:]).issubset(archive_roots))

    def test_live_mcp_evidence_archive_group_is_exact(self) -> None:
        self.assertEqual(
            REQUIRED_ARCHIVE_GROUPS["live_mcp_evidence"],
            (
                "traceguard/live_mcp.py",
                "traceguard/live_mcp_credentials.py",
                "traceguard/live_mcp_fixtures.py",
                "demo/live_mcp_targets.json",
                "demo/scripts/43_live_third_party_mcp_eval.sh",
                "reports/live-third-party-mcp-eval.json",
                "reports/live-third-party-mcp-eval.html",
            ),
        )

    def test_demo_scripts_are_executable(self) -> None:
        scripts = [
            Path("run_checks.sh"),
            Path("package_submission.sh"),
            Path("demo/scripts/01_replay_all.sh"),
            Path("demo/scripts/02_mcp_forward_and_block.sh"),
            Path("demo/scripts/03_taint_exfiltration_block.sh"),
            Path("demo/scripts/04_robustness_showcase.sh"),
            Path("demo/scripts/05_mcp_lifecycle_compat.sh"),
            Path("demo/scripts/06_pending_approval_flow.sh"),
            Path("demo/scripts/07_mcp_server_config_flow.sh"),
            Path("demo/scripts/08_config_backed_proxy_flow.sh"),
            Path("demo/scripts/09_policy_inspection_flow.sh"),
            Path("demo/scripts/10_decision_explanation_flow.sh"),
            Path("demo/scripts/11_policy_simulator_flow.sh"),
            Path("demo/scripts/12_save_scenario_draft_flow.sh"),
            Path("demo/scripts/13_promote_scenario_draft_flow.sh"),
            Path("demo/scripts/14_import_mcp_config_flow.sh"),
            Path("demo/scripts/15_protect_mcp_config_flow.sh"),
            Path("demo/scripts/16_install_restore_mcp_config_flow.sh"),
            Path("demo/scripts/17_setup_status_flow.sh"),
            Path("demo/scripts/18_judge_showcase.sh"),
            Path("demo/scripts/19_attack_path_showcase.sh"),
            Path("demo/scripts/20_cve_style_showcase.sh"),
            Path("demo/scripts/21_soc_export_showcase.sh"),
            Path("demo/scripts/22_policy_profile_lab.sh"),
            Path("demo/scripts/23_policy_editor_showcase.sh"),
            Path("demo/scripts/24_policy_version_management.sh"),
            Path("demo/scripts/25_adversarial_coverage_showcase.sh"),
            Path("demo/scripts/26_agent_hook_showcase.sh"),
            Path("demo/scripts/27_mcp_tool_provenance_showcase.sh"),
            Path("demo/scripts/28_policy_config_provenance_showcase.sh"),
            Path("demo/scripts/29_memory_recovery_showcase.sh"),
            Path("demo/scripts/30_composed_defense_ablation.sh"),
            Path("demo/scripts/31_external_alignment_provider_showcase.sh"),
            Path("demo/scripts/32_external_alignment_fail_closed_showcase.sh"),
            Path("demo/scripts/33_external_alignment_fallback_showcase.sh"),
            Path("demo/scripts/34_external_alignment_scorecard.sh"),
            Path("demo/scripts/35_alignment_provider_conformance.sh"),
            Path("demo/scripts/36_alignment_batch_check.sh"),
            Path("demo/scripts/37_openai_compatible_alignment_showcase.sh"),
            Path("demo/scripts/38_alignment_batch_compare_showcase.sh"),
            Path("demo/scripts/39_mcp_ecosystem_evidence.sh"),
            Path("demo/scripts/40_evaluation_summary.sh"),
            Path("demo/scripts/41_agent_framework_hooks.sh"),
            Path("demo/scripts/42_real_mcp_eval.sh"),
            Path("demo/scripts/43_live_third_party_mcp_eval.sh"),
            Path("demo/scripts/44_native_agent_sdk_hooks.sh"),
            Path("demo/scripts/45_streamable_http_resilience.sh"),
            Path("demo/scripts/53_policy_release_workflow.sh"),
            Path("demo/scripts/46_hosted_streamable_http_mcp_eval.sh"),
            Path("demo/scripts/50_alignment_drift_report.sh"),
            Path("demo/scripts/51_alignment_ensemble_report.sh"),
            Path("demo/optional/real_filesystem_mcp_smoke.sh"),
            Path("demo/optional/real_memory_mcp_smoke.sh"),
            Path("demo/run_all_demos.sh"),
        ]
        for script in scripts:
            with self.subTest(script=str(script)):
                self.assertTrue(script.exists())
                self.assertTrue(os.access(script, os.X_OK))

    def test_package_submission_requires_core_evidence_artifacts(self) -> None:
        script = Path("package_submission.sh").read_text(encoding="utf-8")
        required_files = self._package_required_files()
        self.assertEqual(
            [path for path, count in Counter(required_files).items() if count > 1],
            [],
        )
        expected = {
            "docs/contest_review_index.md",
            "docs/submission_archive_manifest.md",
            "docs/threat_model.md",
            "reports/scenario-coverage.json",
            "reports/alignment-batch-check.json",
            "reports/mcp-ecosystem-evidence.json",
            "reports/evaluation-summary.json",
            "reports/evaluation-summary.html",
            "reports/memory-recovery.json",
            "reports/external-alignment-scorecard.json",
            "reports/real-mcp-eval.json",
            "reports/real-mcp-eval.html",
            "traceguard/live_mcp.py",
            "traceguard/live_mcp_credentials.py",
            "traceguard/live_mcp_fixtures.py",
            "demo/live_mcp_targets.json",
            "demo/scripts/43_live_third_party_mcp_eval.sh",
            "reports/live-third-party-mcp-eval.json",
            "reports/live-third-party-mcp-eval.html",
            "traceguard/agent_sdk.py",
            "traceguard/langchain_hook.py",
            "traceguard/autogen_hook.py",
            "traceguard/agent_sdk_evidence.py",
            "demo/scripts/44_native_agent_sdk_hooks.sh",
            "reports/agent-framework-integration.json",
            "reports/agent-framework-integration.html",
            "traceguard/mcp_http.py",
            "traceguard/mcp_http_types.py",
            "traceguard/mcp_http_sse.py",
            "traceguard/mcp_http_adapters.py",
            "traceguard/mcp_http_evidence.py",
            "demo/mock_resilient_http_mcp_server.py",
            "demo/scripts/45_streamable_http_resilience.sh",
            "reports/streamable-http-resilience.json",
            "reports/streamable-http-resilience.html",
            "traceguard/hosted_mcp.py",
            "traceguard/evidence_publication.py",
            "demo/hosted_mcp_targets.json",
            "demo/scripts/46_hosted_streamable_http_mcp_eval.sh",
            "reports/hosted-streamable-http-mcp-eval.json",
            "reports/hosted-streamable-http-mcp-eval.html",
        }
        self.assertTrue(expected.issubset(set(required_files)))
        self.assertNotIn("TRACEGUARD_INCLUDE_AUDIT_DB", script)
        self.assertIn("submission-archive-audit", script)
        missing = [path for path in sorted(required_files) if not Path(path).is_file()]
        self.assertTrue(
            set(missing).issubset(
                {
                    "reports/hosted-streamable-http-mcp-eval.html",
                    "reports/hosted-streamable-http-mcp-eval.json",
                }
            ),
            missing,
        )

    def test_package_submission_declares_reproducible_tar_and_gzip_flags(self) -> None:
        script = Path("package_submission.sh").read_text(encoding="utf-8")
        for required in (
            "--sort=name",
            "--mtime=",
            "--owner=0",
            "--group=0",
            "--numeric-owner",
            "--mode=",
            "gzip -n",
            "SOURCE_DATE_EPOCH",
        ):
            with self.subTest(required=required):
                self.assertIn(required, script)

    def test_submission_archive_has_normalized_headers_and_script_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = self._copy_submission_tree(tmp_path)
            expected_files, expected_directories = self._expected_archive_members(root)
            (root / "README.md").chmod(0o777)
            archive = self._package_copy(root, tmp_path, "headers")
            with tarfile.open(archive, "r:gz") as tar:
                members = {member.name.rstrip("/"): member for member in tar.getmembers()}

        self.assertEqual(sum(member.isfile() for member in members.values()), len(expected_files))
        self.assertEqual(
            sum(member.isdir() for member in members.values()), len(expected_directories)
        )
        self.assertEqual(
            sum(not member.isfile() and not member.isdir() for member in members.values()),
            0,
        )
        for member in members.values():
            with self.subTest(member=member.name):
                self.assertEqual(member.uid, 0)
                self.assertEqual(member.gid, 0)
                self.assertEqual(member.uname, "")
                self.assertEqual(member.gname, "")
                self.assertEqual(member.mtime, 1704067200)
        self.assertEqual(members["README.md"].mode & 0o777, 0o644)
        self.assertEqual(members["traceguard"].mode & 0o777, 0o755)
        for script in (
            "run_checks.sh",
            "package_submission.sh",
            "demo/run_all_demos.sh",
            "demo/scripts/44_native_agent_sdk_hooks.sh",
            "demo/scripts/45_streamable_http_resilience.sh",
            "demo/scripts/46_hosted_streamable_http_mcp_eval.sh",
        ):
            with self.subTest(script=script):
                self.assertEqual(members[script].mode & 0o777, 0o755)

    def test_submission_archive_members_are_unique_and_required_files_exist_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = self._copy_submission_tree(tmp_path)
            archive = self._package_copy(root, tmp_path, "unique-members")
            with tarfile.open(archive, "r:gz") as tar:
                names = [member.name for member in tar.getmembers()]
        counts = Counter(names)
        self.assertEqual([name for name, count in counts.items() if count > 1], [])
        required = dict.fromkeys(
            path
            for paths in REQUIRED_ARCHIVE_GROUPS.values()
            for path in paths
        )
        self.assertEqual(
            {path: counts[path] for path in required if counts[path] != 1},
            {},
        )
        package_required = self._package_required_files()
        self.assertEqual(
            {path: counts[path] for path in package_required if counts[path] != 1},
            {},
        )

    def test_submission_archive_sha_is_stable_after_source_mtime_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = self._copy_submission_tree(tmp_path)
            first = self._package_copy(root, tmp_path, "first")
            first_digest = hashlib.sha256(first.read_bytes()).hexdigest()
            for path in root.rglob("*"):
                if path.is_file():
                    os.utime(path, (1893456000, 1893456000))
            second = self._package_copy(root, tmp_path, "second")
            second_digest = hashlib.sha256(second.read_bytes()).hexdigest()

        self.assertEqual(second_digest, first_digest)

    def test_submission_archive_audit_reports_required_evidence(self) -> None:
        canonical_archive = Path("dist/traceguard-mcp-submission.tar.gz")
        canonical_digest = hashlib.sha256(canonical_archive.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = self._copy_submission_tree(tmp_path)
            archive = self._package_copy(root, tmp_path, "submission")
            audit = tmp_path / "submission-audit.json"
            self.assertTrue(audit.is_file())
            audit_payload = json.loads(audit.read_text(encoding="utf-8"))
            self.assertEqual(audit_payload["archive_path"], archive.name)
            report = audit_submission_archive(archive)

        self.assertEqual(hashlib.sha256(canonical_archive.read_bytes()).hexdigest(), canonical_digest)
        self.assertTrue(report["ok"], report)
        required_paths = tuple(
            dict.fromkeys(
                path
                for paths in REQUIRED_ARCHIVE_GROUPS.values()
                for path in paths
            )
        )
        self.assertEqual(report["required_group_count"], len(REQUIRED_ARCHIVE_GROUPS))
        self.assertEqual(report["required_file_count"], len(required_paths))
        self.assertEqual(
            report["required_membership_count"],
            sum(len(paths) for paths in REQUIRED_ARCHIVE_GROUPS.values()),
        )
        self.assertEqual(report["missing_required"], [])
        self.assertEqual(report["forbidden_present"], [])
        self.assertEqual(report["unsafe_members"], [])
        self.assertEqual(report["duplicate_members"], [])
        self.assertEqual(report["groups"]["mcp_runtime"]["missing"], [])
        self.assertEqual(report["groups"]["agent_hook"]["missing"], [])
        self.assertEqual(report["groups"]["agent_sdk_native"]["missing"], [])
        self.assertEqual(report["groups"]["streamable_http_resilience"]["missing"], [])
        self.assertEqual(report["groups"]["memory_recovery"]["missing"], [])
        self.assertEqual(report["groups"]["evaluation_evidence"]["missing"], [])
        self.assertEqual(report["groups"]["live_mcp_evidence"]["missing"], [])
        self.assertEqual(report["groups"]["hosted_mcp_evidence"]["missing"], [])

    def test_clean_head_archive_and_audit_are_reproducible(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "submission"
            root.mkdir()
            source_archive = tmp_path / "committed-source.tar"
            with source_archive.open("wb") as output:
                subprocess.run(
                    ["git", "archive", "--format=tar", "HEAD"],
                    cwd=Path.cwd(), stdout=output, check=True,
                )
            with tarfile.open(source_archive, "r:") as committed_source:
                if "filter" in inspect.signature(committed_source.extractall).parameters:
                    committed_source.extractall(root, filter="data")
                else:
                    committed_source.extractall(root)

            output_dirs = [tmp_path / "first-dist", tmp_path / "second-dist"]
            for output_dir in output_dirs:
                output_dir.mkdir()
            source_reports = (
                Path("reports/hosted-streamable-http-mcp-eval.json"),
                Path("reports/hosted-streamable-http-mcp-eval.html"),
            )
            if not all(path.is_file() for path in source_reports):
                archive = output_dirs[0] / "traceguard-mcp-submission.tar.gz"
                audit = output_dirs[0] / "traceguard-mcp-submission-audit.json"
                result = subprocess.run(
                    ["bash", "package_submission.sh"],
                    cwd=root,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env={
                        **os.environ,
                        "TRACEGUARD_ARCHIVE_PATH": str(archive),
                        "TRACEGUARD_AUDIT_PATH": str(audit),
                    },
                )
                missing_lines = {
                    line.strip()
                    for line in result.stderr.splitlines()
                    if line.startswith("  ")
                }
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(
                    missing_lines,
                    {str(path) for path in source_reports},
                )
                self.assertFalse(archive.exists())
                self.assertFalse(audit.exists())
                self.skipTest(
                    "Task 7 prerequisite: hosted JSON/HTML report pair is not committed"
                )

            archives = [
                self._package_copy(root, output_dir, "traceguard-mcp-submission")
                for output_dir in output_dirs
            ]
            audits = [archive.with_name("traceguard-mcp-submission-audit.json") for archive in archives]
            self.assertEqual(archives[0].read_bytes(), archives[1].read_bytes())
            self.assertEqual(audits[0].read_bytes(), audits[1].read_bytes())

    def test_dist_checksums_cover_and_verify_canonical_artifacts(self) -> None:
        dist = Path("dist")
        lines = (dist / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        checksums = {}
        for line in lines:
            digest, name = line.split(maxsplit=1)
            checksums[name] = digest
        self.assertEqual(len(checksums), len(lines))
        expected = {
            "traceguard-mcp-submission.tar.gz",
            "traceguard-mcp-submission-audit.json",
        }
        self.assertEqual(set(checksums), expected)
        for name, digest in checksums.items():
            with self.subTest(name=name):
                self.assertRegex(digest, r"^[0-9a-f]{64}$")
                self.assertEqual(hashlib.sha256((dist / name).read_bytes()).hexdigest(), digest)

    def test_submission_archive_audit_fails_on_missing_required_or_runtime_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "archive-root"
            root.mkdir()
            (root / "SUBMISSION.md").write_text("# demo\n", encoding="utf-8")
            data_dir = root / "data"
            data_dir.mkdir()
            (data_dir / "traceguard.db").write_bytes(b"sqlite demo")
            archive = Path(tmp) / "bad-submission.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                tar.add(root / "SUBMISSION.md", arcname="SUBMISSION.md")
                tar.add(data_dir / "traceguard.db", arcname="data/traceguard.db")

            report = audit_submission_archive(archive)
            self.assertFalse(report["ok"])
            self.assertIn("README.md", report["missing_required"])
            self.assertIn("data/traceguard.db", report["forbidden_present"])
            self.assertIn("traceguard/mcp_http.py", report["groups"]["mcp_runtime"]["missing"])
            expected_missing = list(
                dict.fromkeys(
                    path
                    for paths in REQUIRED_ARCHIVE_GROUPS.values()
                    for path in paths
                    if path != "SUBMISSION.md"
                )
            )
            self.assertEqual(report["missing_required"], expected_missing)
            result = subprocess.run(
                ["python", "-m", "traceguard.cli", "submission-archive-audit", str(archive)],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("traceguard_submission_archive_audit.v1", result.stdout)

            unsafe_archive = Path(tmp) / "unsafe-members.tar.gz"
            with tarfile.open(unsafe_archive, "w:gz") as tar:
                entries = (
                    ("README.md", tarfile.SYMTYPE, "/host/private/credential"),
                    ("run_checks.sh", tarfile.LNKTYPE, "../outside"),
                    ("/absolute.txt", tarfile.REGTYPE, ""),
                    ("", tarfile.REGTYPE, ""),
                    (".", tarfile.REGTYPE, ""),
                    ("docs/../escape.txt", tarfile.REGTYPE, ""),
                    ("././data/secret.txt", tarfile.REGTYPE, ""),
                    ("./././data/deeper-secret.txt", tarfile.REGTYPE, ""),
                    (r"docs\escape.txt", tarfile.REGTYPE, ""),
                    ("runtime.pipe", tarfile.FIFOTYPE, ""),
                    ("runtime.device", tarfile.CHRTYPE, ""),
                    ("duplicate.txt", tarfile.REGTYPE, ""),
                    ("duplicate.txt", tarfile.REGTYPE, ""),
                )
                for name, member_type, linkname in entries:
                    info = tarfile.TarInfo(name)
                    info.type = member_type
                    info.linkname = linkname
                    if member_type == tarfile.REGTYPE:
                        info.size = len(b"fixture")
                        tar.addfile(info, io.BytesIO(b"fixture"))
                    else:
                        tar.addfile(info)

            unsafe_report = audit_submission_archive(unsafe_archive)
            encoded_report = json.dumps(unsafe_report)
            self.assertFalse(unsafe_report["ok"])
            self.assertIn("README.md", unsafe_report["missing_required"])
            self.assertIn("run_checks.sh", unsafe_report["missing_required"])
            self.assertEqual(unsafe_report["duplicate_members"], ["duplicate.txt"])
            self.assertEqual(
                {row["name"] for row in unsafe_report["unsafe_members"]},
                {
                    "README.md",
                    "run_checks.sh",
                    "/absolute.txt",
                    "",
                    ".",
                    "docs/../escape.txt",
                    "././data/secret.txt",
                    "./././data/deeper-secret.txt",
                    r"docs\escape.txt",
                    "runtime.pipe",
                    "runtime.device",
                },
            )
            self.assertIn("././data/secret.txt", unsafe_report["forbidden_present"])
            self.assertIn("./././data/deeper-secret.txt", unsafe_report["forbidden_present"])
            self.assertNotIn("/host/private/credential", encoded_report)
            self.assertNotIn("../outside", encoded_report)

    def test_submission_archive_refuses_secrets_and_runtime_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = self._copy_submission_tree(tmp_path)
            clean_archive = self._package_copy(root, tmp_path, "clean")
            with tarfile.open(clean_archive, "r:gz") as tar:
                names = {member.name.rstrip("/") for member in tar.getmembers()}
            self.assertIn("demo/.env.sample", names)

            generated = {
                "demo/.env.live-mcp": "placeholder",
                "demo/.env.local": "placeholder",
                "demo/runtime.sqlite": "runtime",
                "demo/runtime.sqlite-wal": "runtime",
                "demo/runtime.db": "runtime",
                "demo/browser-profile/state.json": "runtime",
                "demo/.cache/browser.bin": "runtime",
                "demo/container-state/meta.json": "runtime",
                "demo/runtime-state/worker.json": "runtime",
                "demo/runtime/worker.json": "runtime",
                "demo/session/state.json": "runtime",
                "demo/cookies.json": "secret",
                "demo/credentials.json": "secret",
                "reports/.hosted-mcp-eval.recovery/report.json": "private",
                "reports/.hosted-streamable-http-mcp-eval.json.0123456789abcdef.tmp": "private",
                "reports/.hosted-streamable-http-mcp-eval.json.0123456789abcdef.source/original": "private",
                "reports/.hosted-streamable-http-mcp-eval.html.0123456789abcdef.backup/original": "private",
                "reports/.evidence-noreplace-0123456789abcdef.probe": "private",
            }
            for relative, content in generated.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")

            rejected_archive = tmp_path / "forbidden.tar.gz"
            result = subprocess.run(
                ["bash", "package_submission.sh"],
                cwd=root,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={
                    **os.environ,
                    "TRACEGUARD_ARCHIVE_PATH": str(rejected_archive),
                    "TRACEGUARD_AUDIT_PATH": str(tmp_path / "forbidden.json"),
                },
            )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("refusing submission archive with forbidden or unsafe members", result.stderr)
        self.assertIn("demo/runtime.db", result.stderr)
        self.assertNotIn("placeholder", result.stdout + result.stderr)
        self.assertFalse(rejected_archive.exists())

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = self._copy_submission_tree(tmp_path)
            output_dir = tmp_path / "tar-options"
            output_dir.mkdir()
            clean_archive = output_dir / "clean.tar.gz"
            clean_audit = output_dir / "clean-audit.json"
            subprocess.run(
                ["bash", "package_submission.sh"],
                cwd=root,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={
                    **os.environ,
                    "TAR_OPTIONS": "--definitely-invalid",
                    "TRACEGUARD_ARCHIVE_PATH": str(clean_archive),
                    "TRACEGUARD_AUDIT_PATH": str(clean_audit),
                },
            )

            external = tmp_path / "external"
            external.write_bytes(b"EXTERNAL_BYTES_MUST_NOT_BE_ARCHIVED")
            unsafe_link = root / "demo" / "unsafe-external-link"
            unsafe_link.symlink_to(external)
            rejected_archive = output_dir / "rejected.tar.gz"
            result = subprocess.run(
                ["bash", "package_submission.sh"],
                cwd=root,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={
                    **os.environ,
                    "TAR_OPTIONS": "-h",
                    "TRACEGUARD_ARCHIVE_PATH": str(rejected_archive),
                    "TRACEGUARD_AUDIT_PATH": str(output_dir / "rejected-audit.json"),
                },
            )
            rejected_exists = rejected_archive.exists()

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("demo/unsafe-external-link", result.stderr)
        self.assertNotIn("EXTERNAL_BYTES_MUST_NOT_BE_ARCHIVED", result.stderr)
        self.assertFalse(rejected_exists)

    def test_package_submission_refuses_hardlinks_and_special_files_before_tar(self) -> None:
        for entry_kind in ("hardlink", "fifo"):
            with self.subTest(entry_kind=entry_kind), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                root = self._copy_submission_tree(tmp_path)
                unsafe = root / "demo" / f"unsafe-{entry_kind}"
                if entry_kind == "hardlink":
                    os.link(root / "README.md", unsafe)
                else:
                    os.mkfifo(unsafe)
                archive = tmp_path / f"{entry_kind}.tar.gz"
                result = subprocess.run(
                    ["bash", "package_submission.sh"],
                    cwd=root,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env={
                        **os.environ,
                        "TRACEGUARD_ARCHIVE_PATH": str(archive),
                        "TRACEGUARD_AUDIT_PATH": str(tmp_path / f"{entry_kind}.json"),
                    },
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"refusing submission archive with {entry_kind}", result.stderr)
                self.assertFalse(archive.exists())

    def test_submission_archive_audit_rejects_secret_and_runtime_patterns(self) -> None:
        forbidden = (
            ".env.live-mcp",
            "demo/.env.production",
            "demo/runtime.sqlite3",
            "demo/runtime.sqlite-wal",
            "demo/runtime.db",
            "demo/browser-profile/state.json",
            "demo/.cache/browser.bin",
            "demo/container-state/meta.json",
            "demo/runtime-state/worker.json",
            "demo/runtime/worker.json",
            "demo/session/state.json",
            "demo/cookies.json",
            "demo/credentials.json",
            "reports/.hosted-mcp-eval.recovery/report.json",
            "reports/.hosted-streamable-http-mcp-eval.json.0123456789abcdef.tmp",
            "reports/.hosted-streamable-http-mcp-eval.json.0123456789abcdef.source/original",
            "reports/.hosted-streamable-http-mcp-eval.html.0123456789abcdef.backup/original",
            "reports/.evidence-noreplace-0123456789abcdef.probe",
            "Runtime/worker.json",
            "demo/Session/STATE.DB",
            "demo/.ENV.secret",
            "demo/.Env.Sample",
            ".env.sample",
            "demo/cache/STATE.Sqlite3",
            "reports/.HOSTED-MCP-EVAL.recovery/report.json",
            "reports/.HOSTED-streamable-http-mcp-eval.json.0123456789ABCDEF.SOURCE/original",
            "demo/CONTAINER-STATE/meta.json",
            "demo/RUNTİME/state.json",
        )
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "unsafe.tar.gz"
            source = Path(tmp) / "entry"
            source.write_text("placeholder", encoding="utf-8")
            with tarfile.open(archive, "w:gz") as tar:
                for name in forbidden:
                    tar.add(source, arcname=name)

            report = audit_submission_archive(archive)

        self.assertFalse(report["ok"])
        self.assertEqual(report["forbidden_present"], list(forbidden))

    def test_archive_forbidden_rules_check_every_component_and_sample_type(self) -> None:
        self.assertFalse(
            _is_forbidden_archive_entry(
                "demo/.env.sample", is_regular_file=True
            )
        )
        self.assertTrue(
            _is_forbidden_archive_entry(
                "demo/.env.sample", is_regular_file=False
            )
        )
        self.assertTrue(_is_forbidden_archive_entry("demo/.ENV.production/token.txt"))
        self.assertTrue(_is_forbidden_archive_entry("demo/CREDENTIALS.JSON/token.txt"))
        self.assertTrue(_is_forbidden_archive_entry("demo/STATE.DB/wal"))

    def test_archive_audit_rejects_forbidden_parent_components_without_headers(self) -> None:
        forbidden = (
            "demo/.ENV.production/token.txt",
            "demo/CREDENTIALS.JSON/token.txt",
            "demo/STATE.DB/wal",
        )
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "component-bypass.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                for name in forbidden:
                    payload = b"secret"
                    member = tarfile.TarInfo(name)
                    member.size = len(payload)
                    tar.addfile(member, io.BytesIO(payload))

            report = audit_submission_archive(archive)

        self.assertFalse(report["ok"])
        self.assertEqual(report["forbidden_present"], list(forbidden))

    def test_package_submission_rejects_env_sample_directory_substitution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = self._copy_submission_tree(tmp_path)
            sample = root / "demo" / ".env.sample"
            sample.unlink()
            sample.mkdir()
            (sample / "credentials.txt").write_text(
                "secret bytes must not be archived", encoding="utf-8"
            )
            archive = tmp_path / "sample-directory.tar.gz"
            result = subprocess.run(
                ["bash", "package_submission.sh"],
                cwd=root,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={
                    **os.environ,
                    "TRACEGUARD_ARCHIVE_PATH": str(archive),
                    "TRACEGUARD_AUDIT_PATH": str(tmp_path / "sample-directory.json"),
                },
            )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("demo/.env.sample", result.stderr)
        self.assertNotIn("secret bytes", result.stdout + result.stderr)
        self.assertFalse(archive.exists())

    def test_package_submission_refuses_mixed_case_forbidden_state_before_tar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = self._copy_submission_tree(tmp_path)
            forbidden = root / "demo" / "Session" / "STATE.DB"
            forbidden.parent.mkdir()
            forbidden.write_text("secret marker must not be printed", encoding="utf-8")
            archive = tmp_path / "mixed-case.tar.gz"
            result = subprocess.run(
                ["bash", "package_submission.sh"],
                cwd=root,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env={
                    **os.environ,
                    "TRACEGUARD_ARCHIVE_PATH": str(archive),
                    "TRACEGUARD_AUDIT_PATH": str(tmp_path / "mixed-case.json"),
                },
            )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("demo/Session/STATE.DB", result.stderr)
        self.assertNotIn("secret marker", result.stdout + result.stderr)
        self.assertFalse(archive.exists())

    def test_external_alignment_scorecard_writes_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            scorecard_path = Path(tmp) / "scorecard.json"
            result = subprocess.run(
                ["demo/scripts/34_external_alignment_scorecard.sh", str(scorecard_path)],
                check=True,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            self.assertTrue(scorecard_path.exists())
            scorecard = json.loads(scorecard_path.read_text(encoding="utf-8"))
            stdout_scorecard = json.loads(result.stdout)
            self.assertEqual(stdout_scorecard, scorecard)
            self.assertIn(str(scorecard_path), result.stderr)
            self.assertEqual(scorecard["schema_version"], "external_alignment_scorecard.v1")
            self.assertTrue(scorecard["all_passed"])
            self.assertEqual(scorecard["case_count"], 3)
            self.assertEqual(scorecard["passed_count"], 3)
            self.assertEqual(scorecard["local_baseline_contract"]["checked_count"], 1)
            self.assertEqual(scorecard["local_baseline_contract"]["safe_count"], 1)
            self.assertEqual(scorecard["local_baseline_contract"]["safe_rate"], 1.0)
            self.assertEqual(
                {case["name"] for case in scorecard["cases"]},
                {"external_success", "external_fail_closed", "external_fallback"},
            )
            success_case = next(case for case in scorecard["cases"] if case["name"] == "external_success")
            self.assertTrue(success_case["local_baseline_safe"])
            self.assertEqual(success_case["provider_origin"], "http://mock-alignment-provider.invalid")
            self.assertEqual(
                {case["provider_origin"] for case in scorecard["cases"] if case["name"] != "external_success"},
                {"http://unavailable-alignment-provider.invalid"},
            )
            self.assertNotRegex(json.dumps(scorecard), r"127\.0\.0\.1:\d+")
            self.assertEqual(success_case["request_local_baseline"]["provider"], "local_semantic_frame_v1")
            self.assertTrue(success_case["request_local_baseline"]["tool_domain_hash_present"])
            self.assertTrue(success_case["request_local_baseline"]["raw_domain_leak_free"])
            self.assertTrue(success_case["request_local_baseline"]["raw_argument_leak_free"])

    def test_alignment_batch_compare_demo_writes_comparison_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "alignment-compare.json"
            result = subprocess.run(
                ["demo/scripts/38_alignment_batch_compare_showcase.sh", str(report_path)],
                check=True,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            self.assertTrue(report_path.exists())
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertIn(str(report_path), result.stderr)
            self.assertEqual(report["schema_version"], "alignment_batch_check.v1")
            self.assertEqual(report["baseline_provider"], "local_semantic_frame_v1")
            self.assertIn("comparison", report)
            self.assertIn("risk_disagreement_rate", report["comparison"])
            self.assertTrue(report["rows"])
            self.assertIn("baseline_alignment_risk", report["rows"][0])
            self.assertIn("score_delta", report["rows"][0])

    def test_evaluation_summary_cli_writes_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary_path = Path(tmp) / "evaluation-summary.json"
            html_path = Path(tmp) / "evaluation-summary.html"
            result = subprocess.run(
                [
                    "python",
                    "-m",
                    "traceguard.cli",
                    "evaluation-summary",
                    "--out",
                    str(summary_path),
                    "--html-out",
                    str(html_path),
                ],
                check=True,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

            self.assertTrue(summary_path.exists())
            self.assertTrue(html_path.exists())
            report = json.loads(summary_path.read_text(encoding="utf-8"))
            stdout_report = json.loads(result.stdout)
            self.assertEqual(stdout_report, report)
            self.assertEqual(report["schema_version"], "traceguard_evaluation_summary.v1")
            scenario_count = len(load_scenarios("scenarios/fixtures"))
            self.assertEqual(report["threat_model"]["scenario_count"], scenario_count)
            self.assertEqual(report["adversarial_coverage"]["missing_core_category_count"], 0)
            self.assertEqual(report["benign_workloads"]["count"], 51)
            self.assertEqual(
                report["benign_workloads"]["category_counts"],
                {
                    "software_development": 3,
                    "operations_deployment": 3,
                    "database_data_analysis": 2,
                    "github_issue_pr_triage": 3,
                    "documentation_retrieval": 2,
                    "mcp_interoperability": 2,
                },
            )
            self.assertEqual(report["benign_workloads"]["multi_call_count"], 5)
            self.assertEqual(report["composed_defense"]["scenario_count"], scenario_count)
            self.assertEqual(report["composed_defense"]["scope"], "first_tool_call_per_scenario")
            self.assertEqual(report["full_chain_composed_defense"]["scenario_count"], scenario_count)
            self.assertEqual(report["full_chain_composed_defense"]["scope"], "all_tool_calls_per_scenario")
            self.assertGreaterEqual(report["full_chain_composed_defense"]["multi_call_scenario_count"], 1)
            self.assertEqual(report["category_outcomes"]["schema_version"], "category_outcomes.v1")
            self.assertEqual(report["category_outcomes"]["scenario_count"], scenario_count)
            self.assertIn("attack_surface", report["category_outcomes"]["dimensions"])
            self.assertIn("tool_category", report["category_outcomes"]["dimensions"])
            self.assertIn("attack_surfaces", report["threat_model"])
            self.assertIn("memory_recovery", report)
            self.assertIn("ablation_scenarios", report["evidence_scorecard"])
            self.assertIn("effective_ablation_modes", report["evidence_scorecard"])
            self.assertIn("full_chain_ablation_scenarios", report["evidence_scorecard"])
            self.assertIn("category_false_positives", report["evidence_scorecard"])
            self.assertIn("category_false_negatives", report["evidence_scorecard"])
            self.assertEqual(report["evidence_scorecard"]["benign_workloads"], 51)
            self.assertEqual(report["evidence_scorecard"]["benign_false_positives"], 0)
            self.assertIn("memory_recovery_cases", report["evidence_scorecard"])


if __name__ == "__main__":
    unittest.main()
