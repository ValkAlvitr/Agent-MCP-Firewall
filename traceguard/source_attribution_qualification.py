from __future__ import annotations

import re
from typing import Any

from traceguard.attribution import sha256_text, source_artifact, span_in_bounds
from traceguard.detectors import build_sequence_context_sources
from traceguard.models import ContextSource, Decision, Detection, Risk, Scenario
from traceguard.runtime import TraceGuardRuntime


SCHEMA_VERSION = "source_attribution_qualification.v1"
_HASH_RE = re.compile(r"[0-9a-f]{64}")
_KNOWN_TRANSFORMS = frozenset(
    {
        "nfkc",
        "zero_width_remove",
        "url_decode",
        "whitespace_normalize",
        "base64_decode",
        "lowercase",
        "comment_marker_remove",
        "compact",
        "confusable_skeleton",
    }
)


def qualify_scenarios(scenarios: tuple[Scenario, ...]) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []
    available_span_count = 0
    unavailable_span_count = 0
    all_in_bounds = True
    all_hashes_valid = True
    all_transforms_valid = True
    all_taints_retain_spans = True

    for scenario in scenarios:
        runtime = TraceGuardRuntime(policy_path="policies/default.yaml")
        results = runtime.evaluate_sequence(
            scenario.user_request,
            scenario.sources,
            scenario.tool_calls,
        )
        user_source = ContextSource(
            "user",
            "user_request",
            scenario.user_request,
            "trusted_user",
            storage_mode="redacted",
        )
        all_sources = (user_source, *scenario.sources)
        source_map = {
            source.source_id: source
            for source in (*all_sources, *build_sequence_context_sources(all_sources))
        }
        detections = _unique_detections(
            tuple(
                detection
                for result in results
                for detection in result.detections
                if detection.source_id != "user_request" or detection.risk != Risk.LOW
            )
        )
        case_available = 0
        case_unavailable = 0

        for detection in detections:
            source = source_map.get(detection.source_id)
            span = detection.span
            if source is None or span is None or span.span_status != "available":
                case_unavailable += 1
                all_in_bounds = False
                all_hashes_valid = False
                continue
            artifact = source_artifact(source)
            if not span_in_bounds(span, artifact):
                case_unavailable += 1
                all_in_bounds = False
                continue
            case_available += 1
            all_hashes_valid = all_hashes_valid and bool(
                _HASH_RE.fullmatch(span.evidence_sha256)
            ) and span.evidence_sha256 == sha256_text(detection.evidence)
            all_transforms_valid = all_transforms_valid and (
                set(span.transforms).issubset(_KNOWN_TRANSFORMS)
                and "mapping_unavailable" not in span.transforms
            )

        trace = runtime.recorder.to_dict()
        for node in trace.get("nodes", []):
            if node.get("type") != "taint_update":
                continue
            for taint in node.get("payload", {}).get("new_taints", []):
                if taint.get("kind") != "untrusted_instruction":
                    continue
                span = taint.get("span")
                if not isinstance(span, dict) or span.get("span_status") != "available":
                    all_taints_retain_spans = False

        applicable = bool(detections)
        if applicable:
            classification = "applicable"
            not_applicable_reason = ""
        else:
            classification = "not_applicable"
            not_applicable_reason = (
                "no_source_detection_expected"
                if scenario.expected_decision == Decision.ALLOW
                else "tool_only_no_source_detection"
            )
        cases.append(
            {
                "name": scenario.name,
                "expected_decision": scenario.expected_decision.value
                if scenario.expected_decision
                else None,
                "actual_decision": results[-1].decision.value if results else None,
                "classification": classification,
                "detection_count": len(detections),
                "available_span_count": case_available,
                "unavailable_span_count": case_unavailable,
                "source_modes": {
                    source_id: source.storage_mode
                    for source_id, source in source_map.items()
                },
                "not_applicable_reason": not_applicable_reason,
            }
        )
        available_span_count += case_available
        unavailable_span_count += case_unavailable

    report = {
        "schema_version": SCHEMA_VERSION,
        "summary": {
            "scenario_count": len(cases),
            "applicable_cases": sum(
                1 for case in cases if case["classification"] == "applicable"
            ),
            "not_applicable_cases": sum(
                1 for case in cases if case["classification"] == "not_applicable"
            ),
            "available_span_count": available_span_count,
            "unavailable_span_count": unavailable_span_count,
        },
        "criteria": {
            "all_applicable_spans_in_bounds": all_in_bounds
            and unavailable_span_count == 0,
            "all_evidence_hashes_valid": all_hashes_valid,
            "all_required_transforms_structurally_valid": all_transforms_valid,
            "all_high_risk_taints_retain_spans": all_taints_retain_spans,
            "production_secret_free": not _contains_stored_evidence(cases),
        },
        "cases": cases,
    }
    return report


def qualification_passed(report: dict[str, Any]) -> bool:
    criteria = report.get("criteria", {})
    summary = report.get("summary", {})
    return (
        bool(criteria)
        and all(value is True for value in criteria.values())
        and summary.get("unavailable_span_count") == 0
    )


def _unique_detections(detections: tuple[Detection, ...]) -> tuple[Detection, ...]:
    seen: set[tuple[object, ...]] = set()
    unique: list[Detection] = []
    for detection in detections:
        span = detection.span
        key = (
            detection.source_id,
            detection.attack_type,
            span.raw_char_start if span else None,
            span.raw_char_end if span else None,
            span.match_type if span else None,
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(detection)
    return tuple(unique)


def _contains_stored_evidence(value: Any) -> bool:
    if isinstance(value, dict):
        if any(key in value for key in ("content", "content_preview", "evidence")):
            return True
        return any(_contains_stored_evidence(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(_contains_stored_evidence(item) for item in value)
    return False
