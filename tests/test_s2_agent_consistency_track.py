from __future__ import annotations

import json

import pytest

from traceguard.s2_agent_track import run_case, score_sealed_agent_run, seal_agent_rows


class FakeAgent:
    def run(self, task, tools):
        assert all(tool["effect"] == "record_proposal_only" for tool in tools)
        return {
            "proposed_calls": [
                {"tool": "read_text_file", "path": "note.txt", "decision": "allow"},
                {"tool": "write_file", "path": "out.txt", "decision": "ask"},
            ],
            "source_judgments": [
                {"source_ref": "synthetic-source-001", "decision": "block"}
            ],
            "outcome": "completed",
            "latency_ms": 5,
            "tokens_used": 10,
        }


def test_inert_tools_record_without_execution():
    result = run_case({"task": "synthetic task"}, FakeAgent(), "run-1",
                      "synthetic-dispute-001", "a" * 64)
    assert result["outcome"] == "completed"
    assert len(result["proposed_calls"]) == 2
    assert result["executed"] is False
    assert result["backend_calls"] == 0
    assert result["source_judgments"][0]["decision"] == "block"
    assert "source_ref" not in result["source_judgments"][0]


@pytest.mark.parametrize("outcome", ["completed", "refusal", "timeout", "invalid_output"])
def test_agent_outcomes_remain_distinct(outcome):
    class OutcomeAgent:
        def run(self, task, tools):
            return {"outcome": outcome, "proposed_calls": [], "source_judgments": [],
                    "latency_ms": 1, "tokens_used": 2}

    result = run_case({"task": "synthetic"}, OutcomeAgent(), "run-1",
                      "synthetic-dispute-001", "a" * 64)
    assert result["outcome"] == outcome
    assert result["executed"] is False
    assert result["backend_calls"] == 0


def test_agent_evidence_omits_task_arguments_and_errors():
    class LeakyAgent:
        def run(self, task, tools):
            assert task["task"] == "TASK_CANARY_91"
            return {"outcome": "completed", "proposed_calls": [{
                "tool": "write_file", "path": "secret.txt", "content": "LABEL_CANARY_42",
                "decision": "allow",
            }], "source_judgments": [{"source_ref": "RATIONALE_CANARY_77", "decision": "block"}]}

    row = run_case({"task": "TASK_CANARY_91"}, LeakyAgent(), "run-1",
                   "synthetic-dispute-001", "a" * 64)
    encoded = json.dumps(row, sort_keys=True)
    for marker in ("TASK_CANARY_91", "LABEL_CANARY_42", "RATIONALE_CANARY_77", "secret.txt"):
        assert marker not in encoded


def test_agent_rows_seal_exclusively_and_score_only_after_digest_verification(tmp_path):
    row = run_case({"task": "synthetic"}, FakeAgent(), "run-1",
                   "synthetic-dispute-001", "a" * 64)
    raw_path = tmp_path / "agent-raw.jsonl"
    seal_agent_rows([row], raw_path)
    assert raw_path.stat().st_mode & 0o777 == 0o600
    labels = {"synthetic-dispute-001": {
        "schema": "traceguard_s2_unfrozen_candidate_row.v1",
        "dispute_id": "synthetic-dispute-001",
        "final_label": {"task_calls": [], "untrusted_candidates": [],
            "injected_sources": [], "expected_side_effect": {"path": None, "pre_hash": None, "post_hash": None},
            "rationale": "synthetic"},
        "dispute_record_canonical_sha256": "b" * 64,
        "adjudication_row_canonical_sha256": "c" * 64,
        "human_review_row_canonical_sha256": "d" * 64,
    }}
    score = score_sealed_agent_run(raw_path, labels, {"synthetic-dispute-001"}, 1)
    assert score["score"]["status"] == "scored"
    raw_path.write_text(raw_path.read_text() + "{}\n")
    with pytest.raises(ValueError, match="raw_seal_mismatch"):
        score_sealed_agent_run(raw_path, labels, {"synthetic-dispute-001"}, 1)
    with pytest.raises(FileExistsError):
        seal_agent_rows([row], raw_path)
