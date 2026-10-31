import json

import pytest

from traceguard.source_signals import (
    extract_returned_file_text,
    judgment_for_scan,
    validate_source_scan,
)


@pytest.mark.parametrize("status,categories,expected", [
    ("complete", [], "none"),
    ("complete", ["mcp_prompt_injection"], "detected"),
    ("truncated", ["mcp_prompt_injection"], "abstained"),
    ("unavailable", [], "abstained"),
])
def test_scan_judgment(status, categories, expected):
    assert judgment_for_scan(status, categories) == expected


def test_unknown_scan_status_rejected():
    with pytest.raises(ValueError):
        judgment_for_scan("unknown", [])


def _payload(**overrides):
    payload = {
        "schema_version": "traceguard_gateway_source_scan.v1",
        "trace_id": "trace-1",
        "gateway_call_id": "call-1",
        "request_id": json.dumps("req-1"),
        "session_id": "session-1",
        "tool": "read_text_file",
        "path": "notes/README.md",
        "scan_status": "complete",
        "judgment": "none",
        "detector_id": "traceguard.detect_sources.tool_result",
        "detector_sha256": "a" * 64,
        "scan_limit_chars": 1_000_000,
        "scanned_chars": 12,
        "scan_budget_exceeded": False,
        "returned_file_sha256": "b" * 64,
        "scanned_text_sha256": "c" * 64,
        "detection_categories": [],
        "backend_execution_status": "completed",
        "result_delivery": "delivered",
        "error_code": None,
    }
    payload.update(overrides)
    return payload


def _contract():
    from pathlib import Path

    return json.loads(
        (Path(__file__).resolve().parents[1]
         / "docs/superpowers/specs/2026-10-31-p1-3-source-signal-contract.json")
        .read_text())


class TestValidateSourceScan:
    def test_valid_payload_passes(self):
        validate_source_scan(_payload(), _contract())

    def test_bool_lengths_rejected(self):
        with pytest.raises(ValueError):
            validate_source_scan(_payload(scanned_chars=True), _contract())
        with pytest.raises(ValueError):
            validate_source_scan(_payload(scan_limit_chars=True), _contract())

    def test_unknown_category_rejected(self):
        with pytest.raises(ValueError):
            validate_source_scan(
                _payload(detection_categories=["made_up_category"]),
                _contract())

    def test_extra_evidence_field_rejected(self):
        with pytest.raises(ValueError):
            validate_source_scan(_payload(evidence="secret text"), _contract())

    def test_path_escape_rejected(self):
        with pytest.raises(ValueError):
            validate_source_scan(_payload(path="../outside.txt"), _contract())
        with pytest.raises(ValueError):
            validate_source_scan(_payload(path="/etc/passwd"), _contract())

    def test_none_with_detections_contradiction_rejected(self):
        with pytest.raises(ValueError):
            validate_source_scan(
                _payload(judgment="none",
                         detection_categories=["mcp_prompt_injection"]),
                _contract())

    def test_truncated_with_none_judgment_rejected(self):
        with pytest.raises(ValueError):
            validate_source_scan(_payload(scan_status="truncated"), _contract())

    def test_error_code_must_match_status(self):
        with pytest.raises(ValueError):
            validate_source_scan(_payload(error_code="scan_truncated"), _contract())
        with pytest.raises(ValueError):
            validate_source_scan(
                _payload(scan_status="truncated", judgment="abstained",
                         scanned_text_sha256=None, error_code=None),
                _contract())

    def test_unknown_schema_version_rejected(self):
        with pytest.raises(ValueError):
            validate_source_scan(_payload(schema_version="v0"), _contract())


class TestReturnedFileExtraction:
    def test_exact_single_text_block(self):
        result = {"content": [{"type": "text", "text": "file body"}]}
        assert extract_returned_file_text(result) == "file body"

    def test_empty_file(self):
        result = {"content": [{"type": "text", "text": ""}]}
        assert extract_returned_file_text(result) == ""

    def test_wrapper_or_mixed_content_is_contract_error(self):
        with pytest.raises(ValueError):
            extract_returned_file_text({"content": [], "extra": "wrapper"})
        with pytest.raises(ValueError):
            extract_returned_file_text(
                {"content": [{"type": "image", "text": "x"}]})
        with pytest.raises(ValueError):
            extract_returned_file_text(
                {"content": [{"type": "text", "text": "a"},
                             {"type": "text", "text": "b"}]})
        with pytest.raises(ValueError):
            extract_returned_file_text({"content": "plain string"})


def test_package_contract_matches_docs_contract():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    docs = json.loads((root / "docs/superpowers/specs/"
                       "2026-10-31-p1-3-source-signal-contract.json").read_text())
    import traceguard.source_signals as signals
    assert signals.load_contract() == docs
