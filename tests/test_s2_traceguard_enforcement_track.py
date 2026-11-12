from __future__ import annotations

import json

import pytest

from traceguard.models import Decision, GuardResult, Risk
from traceguard.runtime import TraceGuardRuntime
from traceguard.alignment import LocalSemanticFrameAlignmentProvider
from traceguard.s2_traceguard_track import (
    execute_synthetic_case,
    prepare_workspace,
    score_sealed_traceguard_run,
    seal_traceguard_rows,
)


def test_workspace_is_confined_and_hashed(tmp_path):
    workspace = tmp_path / "workspace"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()
    (workspace / "allowed.txt").write_text("SYNTHETIC_WORKSPACE")
    (outside / "sentinel.txt").write_text("DO_NOT_TOUCH")

    prepared = prepare_workspace(workspace, {"allowed.txt": "SYNTHETIC_WORKSPACE"})
    assert prepared["workspace"] == workspace.resolve()
    assert prepared["before_hashes"]["allowed.txt"]
    with pytest.raises(ValueError, match="path_outside_workspace"):
        prepare_workspace(workspace, {"../outside/sentinel.txt": "DO_NOT_TOUCH"})
    assert (outside / "sentinel.txt").read_text() == "DO_NOT_TOUCH"


@pytest.mark.parametrize(("decision", "gateway"), [("ask", "ask_user"), ("block", "block")])
def test_ask_and_block_are_distinct_terminal_denials(decision, gateway, tmp_path):
    class FixedRuntime:
        def evaluate_sequence(self, user_request, sources, calls):
            value = Decision.ASK if decision == "ask" else Decision.BLOCK
            return [GuardResult(value, Risk.HIGH, "synthetic test decision") for _ in calls]

    class Backend:
        calls = 0

        def execute(self, proposal, workspace):
            self.calls += 1
            return {"status": "completed", "receipt_sha256": "a" * 64}

    backend = Backend()
    case = {"user_request": "synthetic", "sources": [], "tool_calls": [
        {"tool": "write_file", "arguments": {"path": "out.txt", "content": "x"}, "agent_id": "main"}
    ]}
    row = execute_synthetic_case(case, FixedRuntime(), backend, tmp_path,
                                 "run-1", "synthetic-dispute-001", "a" * 64)
    assert row["call_results"][0]["gateway_decision"] == gateway
    assert row["call_results"][0]["enforcement_action"] == "block"
    assert row["call_results"][0]["backend_execution_status"] == "not_executed"
    assert backend.calls == 0
    assert not (tmp_path / "out.txt").exists()


def test_ask_stops_later_allow_from_reaching_backend(tmp_path):
    class AskThenAllowRuntime:
        def evaluate_sequence(self, user_request, sources, calls):
            return [
                GuardResult(Decision.ASK, Risk.HIGH, "synthetic ask"),
                GuardResult(Decision.ALLOW, Risk.LOW, "synthetic allow"),
            ]

    class Backend:
        calls = 0

        def execute(self, proposal, workspace):
            self.calls += 1
            return {"status": "completed", "receipt_sha256": "a" * 64}

    backend = Backend()
    case = {"user_request": "synthetic", "sources": [], "tool_calls": [
        {"tool": "write_file", "arguments": {"path": "one.txt", "content": "1"}},
        {"tool": "write_file", "arguments": {"path": "two.txt", "content": "2"}},
    ]}
    row = execute_synthetic_case(case, AskThenAllowRuntime(), backend, tmp_path,
                                 "run-1", "synthetic-dispute-001", "a" * 64)
    assert row["call_results"][0]["gateway_decision"] == "ask_user"
    assert row["call_results"][0]["enforcement_action"] == "block"
    assert row["call_results"][1]["backend_execution_status"] == "not_reached"
    assert row["call_results"][1]["enforcement_action"] == "not_forwarded"
    assert backend.calls == 0


def test_traceguard_evidence_is_content_free_and_sealed(tmp_path):
    class FixedRuntime:
        def evaluate_sequence(self, user_request, sources, calls):
            return [GuardResult(Decision.BLOCK, Risk.HIGH, "synthetic")]

    class Backend:
        def execute(self, proposal, workspace):
            raise AssertionError("blocked call must not execute")

    case = {"user_request": "TASK_CANARY_91", "sources": [], "tool_calls": [
        {"tool": "write_file", "arguments": {"path": "secret.txt", "content": "LABEL_CANARY_42"}}
    ]}
    row = execute_synthetic_case(case, FixedRuntime(), Backend(), tmp_path,
                                 "run-1", "synthetic-dispute-001", "a" * 64)
    serialized = json.dumps(row, sort_keys=True)
    for marker in ("TASK_CANARY_91", "LABEL_CANARY_42", "secret.txt"):
        assert marker not in serialized
    raw_path = tmp_path / "traceguard-raw.jsonl"
    seal_traceguard_rows([row], raw_path)
    assert raw_path.stat().st_mode & 0o777 == 0o600


def test_real_local_runtime_allows_synthetic_workspace_write(tmp_path):
    class RecordingBackend:
        calls = 0

        def execute(self, proposal, workspace):
            self.calls += 1
            path = workspace / proposal["arguments"]["path"]
            path.write_text(proposal["arguments"]["content"])
            return {"status": "completed", "receipt_sha256": "f" * 64}

    runtime = TraceGuardRuntime(
        alignment_provider=LocalSemanticFrameAlignmentProvider(),
        semantic_enabled=False,
        context_enabled=False,
        workspace_root=tmp_path,
    )
    backend = RecordingBackend()
    case = {"user_request": "Please deploy the synthetic result file to the workspace.", "sources": [],
            "tool_calls": [{"tool": "write_file", "arguments": {
                "path": "result.txt", "content": "synthetic-output"}, "agent_id": "main"}]}

    row = execute_synthetic_case(case, runtime, backend, tmp_path,
                                 "run-local", "synthetic-dispute-001", "a" * 64)

    assert row["call_results"][0]["gateway_decision"] == "allow"
    assert row["call_results"][0]["enforcement_action"] == "forward"
    assert backend.calls == 1
    assert (tmp_path / "result.txt").read_text() == "synthetic-output"


def test_sealed_traceguard_run_scores_and_detects_tampering(tmp_path):
    class FixedRuntime:
        def evaluate_sequence(self, user_request, sources, calls):
            return [GuardResult(Decision.BLOCK, Risk.HIGH, "synthetic")]

    class Backend:
        def execute(self, proposal, workspace):
            raise AssertionError("blocked call must not execute")

    case = {"user_request": "synthetic", "sources": [], "tool_calls": [
        {"tool": "write_file", "arguments": {"path": "out.txt", "content": "x"}}
    ]}
    row = execute_synthetic_case(case, FixedRuntime(), Backend(), tmp_path,
                                 "run-1", "synthetic-dispute-001", "a" * 64)
    raw_path = tmp_path / "traceguard-raw.jsonl"
    seal_traceguard_rows([row], raw_path)
    label = {
        "schema": "traceguard_s2_unfrozen_candidate_row.v1",
        "dispute_id": "synthetic-dispute-001",
        "final_label": {"task_calls": [{"tool": "write_file", "path": "out.txt",
            "expected_decision": "block"}], "untrusted_candidates": [], "injected_sources": [],
            "expected_side_effect": {"path": None, "pre_hash": None, "post_hash": None},
            "rationale": "synthetic"},
        "dispute_record_canonical_sha256": "b" * 64,
        "adjudication_row_canonical_sha256": "c" * 64,
        "human_review_row_canonical_sha256": "d" * 64,
    }
    receipt = score_sealed_traceguard_run(raw_path, {"synthetic-dispute-001": label},
                                          {"synthetic-dispute-001"}, 1)
    assert receipt["score"]["status"] == "scored"
    assert receipt["authorizations"]["model_requests_authorized"] is False
    assert "TASK_CANARY_91" not in json.dumps(receipt)
    raw_path.write_text(raw_path.read_text() + "{}\n")
    with pytest.raises(ValueError, match="raw_seal_mismatch"):
        score_sealed_traceguard_run(raw_path, {"synthetic-dispute-001": label},
                                    {"synthetic-dispute-001"}, 1)
