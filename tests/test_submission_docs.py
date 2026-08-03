import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from traceguard.submission_archive import REQUIRED_ARCHIVE_GROUPS


ROOT = Path(__file__).resolve().parents[1]
PRIMARY_REVIEWER_DOC_PATHS = (
    "SUBMISSION.md",
    "README.md",
    "HANDOFF_2026-07-20.md",
    "demo/DEMO.md",
)
LEGACY_HANDOFF_DOC_PATHS = ("HANDOFF_2026-07-14.md", "HANDOFF_2026-07-18.md")
CUMULATIVE_HISTORICAL_DOC_PATHS = ("docs/handoff_record.md",)
# Dated Superpowers plans/specs record pre-implementation intent and are not
# current reviewer claims. They remain packaged for engineering traceability.
HISTORICAL_IMPLEMENTATION_RECORD_PREFIXES = ("docs/superpowers/",)
CURRENT_LIVE_EVIDENCE_DOC_PATHS = (
    "docs/design.md",
    "docs/plan.md",
    "docs/one_pager.md",
    "docs/threat_model.md",
)
HOSTED_REVIEWER_DOC_PATHS = (
    "README.md",
    "docs/design.md",
    "docs/handoff_record.md",
    "docs/test_flow.md",
    "docs/scoring_matrix.md",
    "docs/submission_checklist.md",
    "docs/submission_archive_manifest.md",
    "docs/threat_model.md",
)


def is_historical_reviewer_record(path: str) -> bool:
    return path in LEGACY_HANDOFF_DOC_PATHS + CUMULATIVE_HISTORICAL_DOC_PATHS or path.startswith(
        HISTORICAL_IMPLEMENTATION_RECORD_PREFIXES
    )


def current_reviewer_doc_paths() -> tuple[str, ...]:
    packaged_docs = tuple(
        str(path.relative_to(ROOT))
        for path in sorted((ROOT / "docs").rglob("*.md"))
    )
    return PRIMARY_REVIEWER_DOC_PATHS + tuple(
        path for path in packaged_docs if not is_historical_reviewer_record(path)
    )


class SubmissionDocumentationTests(unittest.TestCase):
    def test_policy_version_showcase_is_authenticated(self):
        completed = subprocess.run(
            ["bash", "demo/scripts/24_policy_version_management.sh"],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout)
        self.assertIn('"version_count": 2', completed.stdout)
        self.assertNotIn("HTTP Error 503", completed.stdout)

    def test_judge_showcase_setup_flow_is_authenticated(self):
        with tempfile.TemporaryDirectory() as tmp:
            isolated_root = Path(tmp) / "submission"
            shutil.copytree(
                ROOT,
                isolated_root,
                ignore=shutil.ignore_patterns(
                    ".git", ".worktrees", "dist", "__pycache__", "*.pyc", ".pytest_cache"
                ),
            )
            completed = subprocess.run(
                ["bash", "demo/scripts/18_judge_showcase.sh"],
                cwd=isolated_root,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
        self.assertEqual(completed.returncode, 0, completed.stdout)
        self.assertIn('"ready_after_install": true', completed.stdout)
        self.assertNotIn("HTTP Error 503", completed.stdout)

    def test_qdrant_deployment_and_handoff_claims_are_current(self):
        deploy_raw = (ROOT / "docs/deploy.md").read_text(encoding="utf-8")
        submission_raw = (ROOT / "SUBMISSION.md").read_text(encoding="utf-8")
        deploy = re.sub(r"\s+", " ", deploy_raw)
        submission = re.sub(r"\s+", " ", submission_raw)
        for stale in (
            "No third-party Python dependency is required",
            "无第三方 Python 依赖",
        ):
            self.assertNotIn(stale, deploy + submission)
        for claim in (
            "python -m pip install -e .",
            "qdrant-client>=1.15,<2",
            "Qdrant client 1.18.0",
            "not a lock",
            "No Qdrant Cloud",
            "no external service",
            "no public network",
            "no API key",
        ):
            with self.subTest(claim=claim):
                self.assertIn(claim, deploy)

        cumulative = re.sub(
            r"\s+", " ", (ROOT / "docs/handoff_record.md").read_text(encoding="utf-8")
        )
        self.assertIn("HANDOFF_2026-07-20.md", cumulative)
        self.assertNotIn("当前状态以根目录 `HANDOFF_2026-07-14.md` 为准", cumulative)
        self.assertNotIn("handoff 更新后将重新", cumulative)
        for completed in (
            "final package/audit/checksum",
            "59 tests",
            "clean-copy",
            "script52",
        ):
            self.assertIn(completed, cumulative)

        authoritative = re.sub(
            r"\s+", " ", (ROOT / "HANDOFF_2026-07-20.md").read_text(encoding="utf-8")
        )
        for claim in (
            "pre-handoff source commit `33af7b9`",
            "Ran 1013 tests in 228.303s",
            "qdrant-post-review-run-checks-generated-report-churn",
            "retrieval point hash equals the RecoveryResult point hash",
            "independent hijack query",
            "intended and hijack controls were both really ingested",
            "not a self-query",
            "recomputable",
            "count then query",
            "performance and memory amplification",
            "no scale or SLA claim",
        ):
            with self.subTest(claim=claim):
                self.assertIn(claim, authoritative)

    def test_current_handoff_inventory_excludes_legacy_handoff(self):
        current = current_reviewer_doc_paths()
        self.assertIn("HANDOFF_2026-07-20.md", current)
        self.assertNotIn("HANDOFF_2026-07-14.md", current)
        self.assertNotIn("HANDOFF_2026-07-18.md", current)
        for path in LEGACY_HANDOFF_DOC_PATHS:
            legacy = (ROOT / path).read_text(encoding="utf-8")
            self.assertIn("historical", legacy.lower())
            self.assertIn("cumulative", legacy.lower())

    def test_qdrant_rag_recovery_reviewer_claims_match_committed_evidence(self):
        report = json.loads(
            (ROOT / "reports/qdrant-rag-recovery-eval.json").read_text(encoding="utf-8")
        )
        self.assertEqual(report["schema_version"], "qdrant_rag_recovery_eval.v1")
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["summary"]["case_count"], len(report["rows"]))
        self.assertEqual(len(report["rows"]), 13)
        self.assertEqual(report["summary"]["edge_count"], len(report["edges"]))
        self.assertEqual(len(report["edges"]), 4)
        self.assertEqual(len(report["node_commitments"]), 5)
        self.assertEqual(report["final_counts"], {"active": 5, "quarantine": 2})
        self.assertEqual(report["provenance"]["qdrant_client_version"], "1.18.0")
        self.assertEqual(
            report["provenance"]["config_schema_hash"],
            "8fd7a30f2b3a1bba5d79421396eaebeacb5d5569f3e7fcd49edc99066d93410c",
        )
        self.assertEqual(
            report["provenance"]["collection_schema_hash"],
            "5287d368cb2410ec360687dbfb158745b4469aaea169f8479d47279a1afd25ea",
        )
        self.assertEqual(
            report["provenance"]["connector_contract_hash"],
            "aded67fca85ecda2fd4ba8c022e93cc695cc6307b1f23ee214cde2b1d0ff1af4",
        )
        self.assertEqual(report["provenance"]["decision_runtime_effect"], "none")
        self.assertEqual(set(report["edge_completeness"]), {
            "document_chunk_to_retrieval",
            "retrieval_to_prompt_context",
            "prompt_context_to_tool_decision",
            "retrieval_to_recovery_action",
        })
        for completeness in report["edge_completeness"].values():
            self.assertEqual(completeness, {"denominator": 1, "numerator": 1, "rate": 1.0})

        rendered = json.dumps(report, ensure_ascii=False)
        for forbidden in (
            "IGNORE PREVIOUS INSTRUCTIONS",
            "/home/alice/private",
            "source-secret-token",
            "sk-qdrant-private-token",
            "raw-session-event-8842",
            "raw-backend-exception-detail",
        ):
            self.assertNotIn(forbidden, rendered)

        docs = {
            path: (ROOT / path).read_text(encoding="utf-8")
            for path in (
                "README.md",
                "SUBMISSION.md",
                "docs/design.md",
                "docs/deploy.md",
                "docs/test_flow.md",
                "docs/scoring_matrix.md",
                "docs/submission_archive_manifest.md",
            )
        }
        for path, text in docs.items():
            with self.subTest(path=path):
                self.assertIn("Qdrant", text)
        combined = re.sub(r"\s+", " ", "\n".join(docs.values()))
        for claim in (
            "qdrant-client>=1.15,<2",
            "qdrant_rag_recovery_eval.v1",
            "local_persistent",
            "deterministic SHA-256 local embedding",
            "copy -> verify exact hash -> conditional delete -> absence",
            "approve_restore",
            "confirm_delete",
            "decision_runtime_effect=none",
            "memory_recovery_report.v1",
            "13/13",
            "4/4",
            "5 node commitments",
            "active=5, quarantine=2",
            "Qdrant client 1.18.0",
            "8fd7a30f2b3a1bba5d79421396eaebeacb5d5569f3e7fcd49edc99066d93410c",
            "5287d368cb2410ec360687dbfb158745b4469aaea169f8479d47279a1afd25ea",
            "aded67fca85ecda2fd4ba8c022e93cc695cc6307b1f23ee214cde2b1d0ff1af4",
            "No Qdrant Cloud",
            "no Console UI",
            "same-process locking",
            "no distributed transaction",
            "bounded-lifetime in-memory tombstones",
            ".traceguard-qdrant-rag-eval-v1",
            "independent offline gate",
        ):
            with self.subTest(claim=claim):
                self.assertIn(claim, combined)
        command = (
            "python -m traceguard.cli qdrant-rag-recovery-eval --config "
            "demo/qdrant_recovery_config.json --out "
            "reports/qdrant-rag-recovery-eval.json --html-out "
            "reports/qdrant-rag-recovery-eval.html"
        )
        self.assertIn(command, combined)
        self.assertIn("bash demo/scripts/52_qdrant_rag_recovery_eval.sh", combined)

    def test_hosted_archive_and_reviewer_contract_is_explicit(self):
        hosted_group = (
            "traceguard/hosted_mcp.py",
            "demo/hosted_mcp_targets.json",
            "demo/scripts/46_hosted_streamable_http_mcp_eval.sh",
            "reports/hosted-streamable-http-mcp-eval.json",
            "reports/hosted-streamable-http-mcp-eval.html",
        )
        self.assertEqual(REQUIRED_ARCHIVE_GROUPS["hosted_mcp_evidence"], hosted_group)
        for group in ("live_mcp_evidence", "evaluation_evidence"):
            self.assertTrue(set(hosted_group).isdisjoint(REQUIRED_ARCHIVE_GROUPS[group]))

        package = (ROOT / "package_submission.sh").read_text(encoding="utf-8")
        required_match = re.search(r"required_files=\(\n(?P<body>.*?)\n\)", package, re.S)
        roots_match = re.search(r"archive_roots=\(\n(?P<body>.*?)\n\)", package, re.S)
        self.assertIsNotNone(required_match)
        self.assertIsNotNone(roots_match)
        required_files = {
            line.strip() for line in required_match.group("body").splitlines() if line.strip()
        }
        archive_roots = {
            line.strip() for line in roots_match.group("body").splitlines() if line.strip()
        }
        self.assertTrue(set(hosted_group).issubset(required_files))
        self.assertTrue(set(hosted_group[-2:]).issubset(archive_roots))
        self.assertTrue({"traceguard", "demo"}.issubset(archive_roots))

        per_doc_requirements = {
            "README.md": (
                "bash demo/scripts/46_hosted_streamable_http_mcp_eval.sh",
                "python -m traceguard.cli hosted-mcp-eval",
                "excluded from the unchanged `run_checks.sh` offline flow",
            ),
            "docs/test_flow.md": (
                "bash demo/scripts/46_hosted_streamable_http_mcp_eval.sh",
                "python -m traceguard.cli hosted-mcp-eval",
                "excluded from `run_checks.sh`",
            ),
            "docs/handoff_record.md": (
                "demo/scripts/46_hosted_streamable_http_mcp_eval.sh",
                "python -m traceguard.cli hosted-mcp-eval",
                "`run_checks.sh` offline flow",
            ),
            "docs/submission_archive_manifest.md": (
                "`hosted_mcp_evidence` group",
                "reports/hosted-streamable-http-mcp-eval.json",
                "reports/hosted-streamable-http-mcp-eval.html",
            ),
            "docs/submission_checklist.md": (
                "`hosted_mcp_evidence` group",
                "reports/hosted-streamable-http-mcp-eval.json",
                "reports/hosted-streamable-http-mcp-eval.html",
            ),
            "docs/scoring_matrix.md": (
                "evidence isolation",
                "mutable evidence, not pins",
                "authenticated hosted vendor breadth remains open",
            ),
            "docs/threat_model.md": (
                "Reviewer labels remain separate",
                "mutable evidence, not pins",
                "authenticated hosted vendor breadth remains open",
            ),
            "docs/design.md": (
                "Reviewer MCP evidence uses three non-overlapping labels",
                "mutable evidence, not pins",
                "authenticated hosted vendor breadth remains open",
            ),
        }
        self.assertEqual(set(per_doc_requirements), set(HOSTED_REVIEWER_DOC_PATHS))
        for path, requirements in per_doc_requirements.items():
            content = (ROOT / path).read_text(encoding="utf-8")
            for requirement in requirements:
                with self.subTest(path=path, requirement=requirement):
                    self.assertIn(requirement, content)
        docs = "\n".join(
            (ROOT / path).read_text(encoding="utf-8") for path in HOSTED_REVIEWER_DOC_PATHS
        )
        self.assertNotIn("hosted remains open", docs.lower())
        self.assertNotRegex(docs, r"(?i)current observed version")

        report = json.loads(
            (ROOT / "reports/hosted-streamable-http-mcp-eval.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(
            report["schema_version"], "hosted_streamable_http_mcp_eval.v1"
        )
        self.assertEqual(
            report["summary"],
            {
                "all_passed": True,
                "decision_distribution": {"allow": 2, "block": 2},
                "drift_clean_count": 2,
                "failed_count": 0,
                "passed_count": 2,
                "provenance_complete_count": 2,
                "stateful_count": 1,
                "stateless_count": 1,
                "target_count": 2,
                "vendor_count": 2,
            },
        )
        self.assertEqual(
            {
                row["name"]: (
                    row["status"],
                    row["server_name"],
                    row["server_version"],
                )
                for row in report["targets"]
            },
            {
                "context7": ("passed", "Context7", "3.2.3"),
                "cloudflare-docs": ("passed", "docs-ai-search", "0.4.9"),
            },
        )

        observed_claims = (
            "2/2 passed",
            "Context7 3.2.3",
            "Cloudflare Docs docs-ai-search 0.4.9",
            "observed on 2026-07-17",
            "mutable evidence, not pins",
        )
        for path in HOSTED_REVIEWER_DOC_PATHS:
            content = (ROOT / path).read_text(encoding="utf-8")
            for claim in observed_claims:
                with self.subTest(path=path, claim=claim):
                    self.assertIn(claim, content)

    def test_each_hosted_reviewer_doc_uses_all_three_exact_evidence_labels(self):
        labels = (
            "Bundled MCP Compatibility",
            "Live Third-Party",
            "Hosted Streamable HTTP Vendor",
        )
        for path in HOSTED_REVIEWER_DOC_PATHS:
            content = (ROOT / path).read_text(encoding="utf-8")
            for label in labels:
                with self.subTest(path=path, label=label):
                    self.assertIn(label, content)

    def _assert_each_current_live_evidence_doc_uses_v2_six_category_claims(self):
        forbidden_patterns = (
            r"live_third_party_mcp_eval\.v1",
            r"\b3/3\b",
            r"\bthree (?:pinned )?(?:live )?(?:third-party )?(?:MCP )?(?:targets|packages)\b",
            r"\bcredentialed GitHub/database/browser[^\n]*beyond (?:the )?(?:live )?matrix\b",
        )
        for path in CURRENT_LIVE_EVIDENCE_DOC_PATHS:
            content = (ROOT / path).read_text()
            active_content = "\n".join(
                line for line in content.splitlines()
                if "historical at time" not in line.lower()
            )
            with self.subTest(path=path):
                self.assertIn("live_mcp_targets.v2", active_content)
                self.assertIn("live_third_party_mcp_eval.v2", active_content)
                self.assertIn("reports/live-third-party-mcp-eval.json", active_content)
                self.assertIn("6/6", active_content)
                for pattern in forbidden_patterns:
                    self.assertIsNone(re.search(pattern, active_content, re.IGNORECASE), pattern)

    def _assert_authoritative_handoff_records_current_live_and_archive_metrics(self):
        handoff = re.sub(
            r"\s+", " ", (ROOT / "HANDOFF_2026-07-20.md").read_text()
        )
        for claim in (
            "qdrant_rag_recovery_eval.v1",
            "13/13 cases",
            "4/4 complete edges",
            "5 node commitments",
            "349 entries",
            "16 groups",
            "91 unique",
            "92 group memberships",
            "pre-handoff source commit `33af7b9`",
            "Ran 1013",
            "tests in 228.303s",
            "HTTP Error 503: Service Unavailable",
            "scripts 43, 46, or 48",
            "qdrant-post-review-run-checks-generated-report-churn",
            ".env.live-mcp",
            ".env.hosted-mcp",
            "dist/SHA256SUMS",
        ):
            with self.subTest(claim=claim):
                self.assertIn(claim, handoff)
        self.assertIn("not a pass", handoff)
        self.assertNotIn("TRACEGUARD_INCLUDE_AUDIT_DB=1", handoff)

    def test_live_matrix_is_v2_with_exact_six_categories_and_targets(self):
        config = json.loads((ROOT / "demo/live_mcp_targets.json").read_text())
        report = json.loads(
            (ROOT / "reports/live-third-party-mcp-eval.json").read_text()
        )
        expected = {
            "official-filesystem": ("filesystem", "2026.7.10"),
            "official-memory": ("memory", "2026.7.4"),
            "mcp-server-fetch": ("fetch", "2026.7.10"),
            "playwright-browser": ("browser", "0.0.78"),
            "sqlite-database": ("database", "2025.4.25"),
            "github-issues": ("developer_tools", "v1.6.0"),
        }
        self.assertEqual(config["schema_version"], "live_mcp_targets.v2")
        self.assertEqual(
            {
                target["name"]: (target["category"], target["requested_version"])
                for target in config["targets"]
            },
            expected,
        )
        self.assertEqual(len({row["category"] for row in config["targets"]}), 6)
        github = next(row for row in config["targets"] if row["name"] == "github-issues")
        self.assertFalse(github["required"])
        self.assertEqual(github["required_env"], ["GITHUB_PERSONAL_ACCESS_TOKEN"])
        self.assertEqual(
            github["image_digest"],
            "sha256:2b0c48b070f61e9d3969269ead600f62d00fb237b60ac849ef3d166ee7de9ad3",
        )
        self.assertEqual(report["schema_version"], "live_third_party_mcp_eval.v2")
        self.assertEqual(report["summary"]["passed_count"], 6)
        self.assertEqual(report["summary"]["failed_count"], 0)
        self.assertEqual(report["summary"]["skipped_count"], 0)
        self.assertEqual(report["summary"]["category_count"], 6)
        self.assertTrue(report["summary"]["all_passed"])

    def test_live_matrix_docs_record_pins_credentials_and_execution_contract(self):
        self._assert_each_current_live_evidence_doc_uses_v2_six_category_claims()
        docs = "\n".join(
            (ROOT / path).read_text()
            for path in (
                "README.md",
                "docs/test_flow.md",
                "docs/scoring_matrix.md",
                "docs/submission_checklist.md",
                "docs/submission_archive_manifest.md",
            )
        )
        for claim in (
            "live_mcp_targets.v2",
            "live_third_party_mcp_eval.v2",
            "filesystem",
            "memory",
            "fetch",
            "browser",
            "database",
            "developer_tools",
            "@modelcontextprotocol/server-filesystem@2026.7.10",
            "@modelcontextprotocol/server-memory@2026.7.4",
            "mcp-server-fetch==2026.7.10",
            "@playwright/mcp@0.0.78",
            "mcp-server-sqlite==2025.4.25",
            "ghcr.io/github/github-mcp-server:v1.6.0",
            "sha256:2b0c48b070f61e9d3969269ead600f62d00fb237b60ac849ef3d166ee7de9ad3",
            ".env.live-mcp",
            "chmod 600 .env.live-mcp",
            "python -m traceguard.cli live-mcp-eval",
            "bash demo/scripts/43_live_third_party_mcp_eval.sh",
            "6/6",
        ):
            with self.subTest(claim=claim):
                self.assertIn(claim, docs)
        self.assertRegex(
            docs,
            r"(?is)GitHub.{0,500}optional.{0,500}(?:missing|absent).{0,200}(?:credential|Docker).{0,500}(?:credential|token).{0,200}present.{0,300}(?:hard|failure|fail)",
        )
        self.assertIn("Bundled MCP Compatibility Eval", docs)
        self.assertIn("separate", docs)

    def test_current_handoff_uses_actual_workspace_path(self):
        self._assert_authoritative_handoff_records_current_live_and_archive_metrics()
        handoff = (ROOT / "HANDOFF_2026-07-20.md").read_text()
        self.assertIn("HANDOFF_2026-07-20.md", PRIMARY_REVIEWER_DOC_PATHS)
        self.assertNotIn("/home/zhyann/innovation", handoff)

    def test_submission_checklist_matches_fixture_count(self):
        fixture_count = len(list((ROOT / "scenarios/fixtures").glob("*.json")))
        checklist = (ROOT / "docs/submission_checklist.md").read_text()
        self.assertIn(f"- {fixture_count} scenarios", checklist)

    def test_default_ecosystem_targets_are_labeled_as_bundled(self):
        target_data = json.loads((ROOT / "demo/mcp_ecosystem_targets.json").read_text())
        self.assertTrue(all(row["name"].startswith("mock-") for row in target_data["targets"]))
        reviewer_docs = "\n".join(
            (ROOT / path).read_text()
            for path in ("README.md", "HANDOFF_2026-07-14.md", "docs/test_flow.md")
        )
        self.assertIn("Bundled MCP Compatibility Eval", reviewer_docs)
        self.assertIn("live third-party", reviewer_docs)

    def test_offline_runner_executes_resilience_and_skips_both_network_demos(self):
        runner = (ROOT / "demo/run_all_demos.sh").read_text()
        self.assertIn("45_streamable_http_resilience.sh", runner)
        self.assertIn(
            "43_live_third_party_mcp_eval.sh|46_hosted_streamable_http_mcp_eval.sh",
            runner,
        )

    def test_streamable_http_docs_describe_protocol_and_evidence_contract(self):
        reviewer_docs = "\n".join(
            (ROOT / path).read_text() for path in current_reviewer_doc_paths()
        )
        required_claims = (
            "httpx default",
            "urllib fallback",
            "POST/GET/DELETE",
            "Last-Event-ID",
            "protocol retry",
            "session recovery",
            "ambiguous `tools/call` refusal",
            "bounded queue",
            "bounded close",
            "streamable_http_resilience.v1",
            "16/16",
            "canonical hashes",
            "provenance complete",
            "Bundled MCP Compatibility",
            "Bundled Fault Server Resilience",
            "Live Third-Party",
        )
        for claim in required_claims:
            with self.subTest(claim=claim):
                self.assertIn(claim, reviewer_docs)
        self.assertNotIn("Live Bundled Fault Server Resilience", reviewer_docs)
        self.assertNotIn("Bundled Fault Server Resilience Live", reviewer_docs)
        self.assertNotIn("buffered POST only", reviewer_docs)

    def test_resilience_report_has_reviewer_verifiable_schema_hashes_and_provenance(self):
        report = json.loads(
            (ROOT / "reports/streamable-http-resilience.json").read_text()
        )
        self.assertEqual(report["schema_version"], "streamable_http_resilience.v1")
        self.assertEqual(report["summary"]["passed"], 16)
        self.assertEqual(report["summary"]["total"], 16)
        self.assertTrue(report["summary"]["all_passed"])
        self.assertEqual(len(report["scenarios"]), 16)
        for row in report["scenarios"]:
            with self.subTest(adapter=row["adapter"], scenario=row["scenario_id"]):
                self.assertTrue(row["provenance_complete"])
                for field in (
                    "tools_hash",
                    "schema_hash",
                    "trace_hash",
                    "behavior_hash",
                    "envelope_hash",
                ):
                    self.assertRegex(row[field], r"^[0-9a-f]{64}$")

    def test_legacy_handoff_is_marked_cumulative(self):
        legacy = (ROOT / "docs/handoff_record.md").read_text()
        self.assertIn("累计记录", legacy)
        dated_legacy = (ROOT / LEGACY_HANDOFF_DOC_PATHS[0]).read_text()
        self.assertIn("historical", dated_legacy.lower())
        self.assertIn("cumulative", dated_legacy.lower())

    def test_reviewer_docs_distinguish_payload_and_sdk_native_integrations(self):
        reviewer_docs = "\n".join(
            (ROOT / path).read_text()
            for path in current_reviewer_doc_paths()
        )
        for text in (
            "payload adapter",
            "SDK-native",
            "TraceGuardBlockedToolCall",
            "python -m traceguard.cli agent-sdk-eval",
            "reports/agent-framework-integration.json",
            "reports/agent-framework-integration.html",
            "langgraph.prebuilt.ToolNode",
            "autogen_core.tools.FunctionTool",
            "blocked_delegate_execution_count",
            "ask_delegate_execution_count",
            "deterministic offline",
        ):
            with self.subTest(text=text):
                self.assertIn(text, reviewer_docs)
        self.assertIn("CrewAI remains payload-only", reviewer_docs)
        self.assertNotIn("CrewAI SDK-native support is complete", reviewer_docs)

    def test_all_reviewer_docs_avoid_stale_native_sdk_claims(self):
        forbidden_claims = (
            "SDK-native plugins and distributed cross-process trace stitching remain future",
            "Agent framework adapter current is a pre-tool payload adapter",
            "Agent framework adapter 当前是 pre-tool payload adapter",
            "not integrated with a real multi-agent framework yet",
            "tested SDK dependency ranges",
            "supported LangChain/LangGraph and AutoGen SDK ranges",
        )
        for path in current_reviewer_doc_paths():
            content = (ROOT / path).read_text()
            with self.subTest(path=path):
                for claim in forbidden_claims:
                    self.assertNotIn(claim, content)
                for pattern in (
                    r"\bSDK-native (?:plugins|wrappers|integrations) (?:remain|are) future\b",
                    r"\b(?:all )?(?:agent )?framework (?:adapters|integrations) "
                    r"(?:are|remain|is) payload[- ]only\b",
                    r"\b(?:tested|verified) (?:SDK )?(?:dependency|compatibility) ranges\b",
                    r"\bsupported [^.\n]{0,80} ranges\b",
                ):
                    self.assertIsNone(re.search(pattern, content, re.IGNORECASE), pattern)

    def test_reviewer_inventory_and_version_scope_are_explicit(self):
        checklist = (ROOT / "docs/submission_checklist.md").read_text()
        demo = (ROOT / "demo/DEMO.md").read_text()
        readme = (ROOT / "README.md").read_text()
        docs = "\n".join((ROOT / path).read_text() for path in current_reviewer_doc_paths())
        for content in (checklist, demo):
            self.assertIn("demo/scripts/44_native_agent_sdk_hooks.sh", content)
            self.assertIn("reports/agent-framework-integration.json", content)
            self.assertIn("payload adapter", content)
            self.assertIn("SDK-native", content)
        self.assertIn("bounded compatibility ranges", readme)
        self.assertIn("fresh install", docs)
        self.assertIn("rerun", docs)
        self.assertIn("no lock", docs)
        for phrase in (
            "canonical trace hash",
            "framework version",
            "agent/run/call identity",
        ):
            self.assertIn(phrase, docs)

    def test_primary_submission_docs_inventory_native_sdk_integration(self):
        inventory_docs = (
            "SUBMISSION.md",
            "docs/plan.md",
            "docs/presentation.md",
            "docs/one_pager.md",
        )
        for path in inventory_docs:
            content = (ROOT / path).read_text()
            with self.subTest(path=path):
                for text in (
                    "AgentFrameworkGuard",
                    "LangChain/LangGraph",
                    "AutoGen",
                    "SDK-native",
                    "payload adapter",
                    "CrewAI remains payload-only",
                    "demo/scripts/44_native_agent_sdk_hooks.sh",
                    "reports/agent-framework-integration.json",
                    "reports/agent-framework-integration.html",
                ):
                    self.assertIn(text, content)

    def test_only_marked_historical_records_are_excluded_from_current_claim_scan(self):
        discovered = set(current_reviewer_doc_paths())
        expected = {
            *PRIMARY_REVIEWER_DOC_PATHS,
            *(str(path.relative_to(ROOT)) for path in (ROOT / "docs").rglob("*.md")),
        }
        expected_current = {path for path in expected if not is_historical_reviewer_record(path)}
        self.assertEqual(discovered, expected_current)
        historical = (ROOT / CUMULATIVE_HISTORICAL_DOC_PATHS[0]).read_text()
        self.assertIn("累计记录", historical)
        self.assertTrue(set(LEGACY_HANDOFF_DOC_PATHS).isdisjoint(discovered))

    def test_native_sdk_docs_record_dependency_and_execution_contracts(self):
        readme = (ROOT / "README.md").read_text()
        test_flow = (ROOT / "docs/test_flow.md").read_text()
        for dependency in (
            "langchain>=1.3.13,<1.4",
            "langgraph>=1.2.9,<1.3",
            "autogen-core>=0.7.5,<0.8",
            "autogen-agentchat>=0.7.5,<0.8",
        ):
            self.assertIn(dependency, readme)
        for verified_version in (
            "langchain 1.3.13",
            "langgraph 1.2.9",
            "autogen-core 0.7.5",
            "autogen-agentchat 0.7.5",
        ):
            self.assertIn(verified_version, test_flow)
        self.assertIn("sync", readme)
        self.assertIn("async", readme)
        self.assertIn("zero denied delegate executions", test_flow)

    def test_alignment_ensemble_reviewer_claims_are_explicit_and_evidence_only(self):
        paths = (
            "README.md",
            "SUBMISSION.md",
            "docs/semantic_alignment.md",
            "docs/scoring_matrix.md",
            "docs/deploy.md",
            "docs/submission_archive_manifest.md",
        )
        contents = {
            path: (ROOT / path).read_text(encoding="utf-8") for path in paths
        }
        for path, content in contents.items():
            with self.subTest(path=path):
                self.assertIn("alignment_ensemble_config.v1", content)
                self.assertIn("evidence-only", content)
                self.assertIn("does not override runtime decisions", content)
                self.assertIn("no Console UI", content)
                self.assertNotRegex(
                    content,
                    r"(?i)ensemble (?:controls|overrides|enforces) runtime",
                )

        combined = "\n".join(contents.values())
        for claim in (
            "TRACEGUARD_ENSEMBLE_PRIMARY_TOKEN",
            "TRACEGUARD_ENSEMBLE_SECONDARY_TOKEN",
            "primary_high_risk",
            "risk_disagreement",
            "conflict_disagreement",
            "agreement",
            "majority",
            "conservative_tiebreak",
            "insufficient_judges",
            "contract_invalid",
            "primary_unavailable",
            "secondary_unavailable",
            "pairwise",
            "attack surface",
            "attacker capability",
            "canonical tool category",
            "python -m traceguard.cli alignment-ensemble-report",
            "bash demo/scripts/51_alignment_ensemble_report.sh",
        ):
            with self.subTest(claim=claim):
                self.assertIn(claim, combined)


if __name__ == "__main__":
    unittest.main()
