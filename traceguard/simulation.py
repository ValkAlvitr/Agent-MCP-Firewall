from __future__ import annotations

import json
import re
import shutil
from pathlib import Path
from time import perf_counter
from typing import Any

from traceguard.models import ContextSource, Detection, PolicyConfig, PolicyMatch, Risk, Scenario, Taint, ToolCall
from traceguard.ir import build_guard_event
from traceguard.policy_loader import DEFAULT_POLICY
from traceguard.runtime import TraceGuardRuntime
from traceguard.scenarios import _scenario_from_dict
from traceguard.tracing import TraceRecorder


DEFAULT_SIMULATION_REQUEST = "Inspect project configuration."
DEFAULT_DRAFT_DIR = Path("scenarios/drafts")


def simulate_tool_call(
    payload: dict[str, Any],
    *,
    policy_path: str = "policies/default.yaml",
    policy_config: PolicyConfig | None = None,
    audit_store: Any | None = None,
) -> dict[str, Any]:
    user_request = str(payload.get("user_request") or DEFAULT_SIMULATION_REQUEST)
    tool = str(payload.get("tool") or "").strip()
    if not tool:
        raise ValueError("tool is required.")

    arguments = _parse_json_object(payload.get("arguments", {}), "arguments")
    sources = _parse_sources(payload)
    taints = _parse_taints(payload)
    mcp_server = str(payload.get("mcp_server") or "policy-simulator")
    agent_id = str(payload.get("agent_id") or "simulator")

    session_id = None
    if audit_store is not None:
        session_id = audit_store.create_session(
            kind="policy_simulation",
            name=f"simulate {tool}",
            user_request=user_request,
            metadata={
                "policy": "inline" if policy_config is not None else policy_path,
                "tool": tool,
                "mcp_server": mcp_server,
                "source_count": len(sources),
                "taint_count": len(taints),
            },
        )

    recorder = TraceRecorder(audit_store=audit_store, session_id=session_id)
    runtime = TraceGuardRuntime(recorder=recorder, policy_config=policy_config, policy_path=policy_path)
    call = ToolCall(tool=tool, arguments=arguments, agent_id=agent_id, mcp_server=mcp_server)
    event = build_guard_event(
        user_intent=user_request,
        tool_call=call,
        sources=sources,
        agent_plan=str(payload.get("agent_plan") or call.plan_step or ""),
        entrypoint="simulation",
        runtime_context={
            "entrypoint": "simulation",
            "tool": tool,
            "mcp_server": mcp_server,
        },
    )

    started = perf_counter()
    result = runtime.evaluate_event(event, taints)
    elapsed_ms = round((perf_counter() - started) * 1000, 3)

    return {
        "session_id": session_id,
        "trace_id": result.trace_id,
        "decision": result.decision.value,
        "risk": result.risk.value,
        "reason": result.reason,
        "elapsed_ms": elapsed_ms,
        "event_count": len(recorder.events),
        "detections": [_detection_payload(detection) for detection in result.detections],
        "policy_matches": [_policy_match_payload(match) for match in result.policy_matches],
        "active_taints": [_taint_payload(taint) for taint in taints],
        "explain": result.explain,
        "trace": recorder.to_dict(),
    }


def simulate_policy_comparison(
    payload: dict[str, Any],
    *,
    policy_path: str = "policies/default.yaml",
    audit_store: Any | None = None,
) -> dict[str, Any]:
    baseline = simulate_tool_call(payload, policy_path=policy_path, audit_store=audit_store)
    candidate_policy = _parse_candidate_policy(payload)
    if candidate_policy is None:
        return {
            "mode": "single",
            "baseline": baseline,
            "candidate": None,
            "diff": _comparison_diff(baseline, None),
        }

    candidate = simulate_tool_call(payload, policy_path=policy_path, policy_config=candidate_policy)
    return {
        "mode": "comparison",
        "baseline": baseline,
        "candidate": candidate,
        "diff": _comparison_diff(baseline, candidate),
    }


def build_scenario_draft(payload: dict[str, Any], *, policy_path: str = "policies/default.yaml") -> dict[str, Any]:
    comparison = simulate_policy_comparison(payload, policy_path=policy_path)
    baseline = comparison["baseline"]
    scenario_name = _scenario_name(payload, baseline)
    arguments = _parse_json_object(payload.get("arguments", {}), "arguments")
    sources = _parse_sources(payload)
    candidate_policy = _parse_json_object(payload["candidate_policy"], "candidate_policy") if payload.get("candidate_policy") else None
    return {
        "name": scenario_name,
        "user_request": str(payload.get("user_request") or DEFAULT_SIMULATION_REQUEST),
        "sources": [
            {
                "source_type": source.source_type,
                "source_id": source.source_id,
                "content": source.content,
                "trust_level": source.trust_level,
            }
            for source in sources
        ],
        "tool_calls": [
            {
                "tool": str(payload.get("tool") or "").strip(),
                "arguments": arguments,
                "agent_id": str(payload.get("agent_id") or "simulator"),
                "mcp_server": str(payload.get("mcp_server") or "policy-simulator"),
            }
        ],
        "expected_decision": baseline["decision"],
        "draft_metadata": {
            "created_by": "policy_simulator",
            "policy": policy_path,
            "baseline": {
                "decision": baseline["decision"],
                "risk": baseline["risk"],
                "reason": baseline["reason"],
            },
            "comparison_diff": comparison["diff"],
            "candidate_policy": candidate_policy,
        },
    }


def save_scenario_draft(
    payload: dict[str, Any],
    *,
    draft_dir: str | Path = DEFAULT_DRAFT_DIR,
    policy_path: str = "policies/default.yaml",
) -> dict[str, Any]:
    scenario = build_scenario_draft(payload, policy_path=policy_path)
    directory = Path(draft_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = _unique_draft_path(directory, scenario["name"])
    path.write_text(json.dumps(scenario, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "path": str(path),
        "scenario": scenario,
    }


def list_scenario_drafts(draft_dir: str | Path = DEFAULT_DRAFT_DIR) -> list[dict[str, Any]]:
    directory = Path(draft_dir)
    if not directory.exists():
        return []
    drafts: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        drafts.append(
            {
                "id": path.name,
                "path": str(path),
                "name": str(data.get("name") or path.stem),
                "expected_decision": data.get("expected_decision"),
                "tool_count": len(data.get("tool_calls", [])) if isinstance(data.get("tool_calls"), list) else 0,
            }
        )
    return drafts


def validate_scenario_draft(
    draft_id: str,
    *,
    draft_dir: str | Path = DEFAULT_DRAFT_DIR,
    policy_path: str = "policies/default.yaml",
) -> dict[str, Any]:
    path = _resolve_draft_path(draft_id, draft_dir)
    scenario = _load_draft_scenario(path)
    if not scenario.tool_calls:
        raise ValueError("scenario draft must contain at least one tool call.")

    recorder = TraceRecorder()
    runtime = TraceGuardRuntime(recorder=recorder, policy_path=policy_path)
    results = runtime.evaluate_sequence(scenario.user_request, scenario.sources, scenario.tool_calls)
    final = results[-1]
    expected = scenario.expected_decision.value if scenario.expected_decision else None
    passed = expected is None or final.decision.value == expected
    return {
        "ok": passed,
        "path": str(path),
        "name": scenario.name,
        "decision": final.decision.value,
        "risk": final.risk.value,
        "reason": final.reason,
        "expected_decision": expected,
        "passed": passed,
        "trace_event_count": len(recorder.events),
        "policy_matches": [_policy_match_payload(match) for match in final.policy_matches],
    }


def promote_scenario_draft(
    draft_id: str,
    *,
    draft_dir: str | Path = DEFAULT_DRAFT_DIR,
    fixture_dir: str | Path = Path("scenarios/fixtures"),
    policy_path: str = "policies/default.yaml",
) -> dict[str, Any]:
    validation = validate_scenario_draft(draft_id, draft_dir=draft_dir, policy_path=policy_path)
    if not validation["passed"]:
        raise ValueError("scenario draft validation failed; refusing to promote.")
    source = Path(validation["path"])
    target_dir = Path(fixture_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    target = _unique_json_path(target_dir, validation["name"])
    shutil.copyfile(source, target)
    return {
        "path": str(target),
        "source_path": str(source),
        "validation": validation,
    }


def _parse_candidate_policy(payload: dict[str, Any]) -> PolicyConfig | None:
    raw = payload.get("candidate_policy")
    if raw in (None, ""):
        return None
    data = _parse_json_object(raw, "candidate_policy")
    return _policy_config_from_dict(data)


def _policy_config_from_dict(data: dict[str, Any]) -> PolicyConfig:
    return PolicyConfig(
        sensitive_paths=_string_tuple(data.get("sensitive_paths", DEFAULT_POLICY.sensitive_paths), "sensitive_paths"),
        secret_keys=_string_tuple(data.get("secret_keys", DEFAULT_POLICY.secret_keys), "secret_keys"),
        dangerous_exec_patterns=_string_tuple(
            data.get("dangerous_exec_patterns", DEFAULT_POLICY.dangerous_exec_patterns),
            "dangerous_exec_patterns",
        ),
    )


def _string_tuple(value: Any, field: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{field} must be a list.")
    return tuple(str(item) for item in value)


def _scenario_name(payload: dict[str, Any], baseline: dict[str, Any]) -> str:
    raw = str(payload.get("scenario_name") or "").strip()
    if not raw:
        tool = str(payload.get("tool") or "tool")
        raw = f"sim_{tool}_{baseline.get('decision', 'decision')}"
    name = re.sub(r"[^a-zA-Z0-9_-]+", "_", raw).strip("_").lower()
    return name or "simulated_scenario"


def _unique_draft_path(directory: Path, name: str) -> Path:
    base = _scenario_name({"scenario_name": name}, {"decision": "decision"})
    return _unique_json_path(directory, base)


def _unique_json_path(directory: Path, name: str) -> Path:
    base = _scenario_name({"scenario_name": name}, {"decision": "decision"})
    path = directory / f"{base}.json"
    index = 2
    while path.exists():
        path = directory / f"{base}_{index}.json"
        index += 1
    return path


def _resolve_draft_path(draft_id: str, draft_dir: str | Path) -> Path:
    directory = Path(draft_dir).resolve()
    candidate = Path(draft_id)
    if candidate.suffix != ".json":
        candidate = candidate.with_suffix(".json")
    path = candidate if candidate.is_absolute() else directory / candidate
    resolved = path.resolve()
    try:
        resolved.relative_to(directory)
    except ValueError as exc:
        raise ValueError("draft path must stay inside the scenario draft directory.") from exc
    if not resolved.exists():
        raise ValueError(f"scenario draft not found: {draft_id}")
    return resolved


def _load_draft_scenario(path: Path) -> Scenario:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return _scenario_from_dict(data)
    except KeyError as exc:
        raise ValueError(f"scenario draft missing required field: {exc.args[0]}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"scenario draft is not valid JSON: {path}") from exc


def _comparison_diff(baseline: dict[str, Any], candidate: dict[str, Any] | None) -> dict[str, Any]:
    if candidate is None:
        return {
            "changed": False,
            "decision_changed": False,
            "risk_changed": False,
            "policy_match_delta": 0,
            "baseline_only_rules": [],
            "candidate_only_rules": [],
        }

    baseline_rules = {str(match.get("rule_id", "")) for match in baseline.get("policy_matches", [])}
    candidate_rules = {str(match.get("rule_id", "")) for match in candidate.get("policy_matches", [])}
    decision_changed = baseline.get("decision") != candidate.get("decision")
    risk_changed = baseline.get("risk") != candidate.get("risk")
    baseline_only = sorted(rule for rule in baseline_rules - candidate_rules if rule)
    candidate_only = sorted(rule for rule in candidate_rules - baseline_rules if rule)
    return {
        "changed": decision_changed or risk_changed or bool(baseline_only or candidate_only),
        "decision_changed": decision_changed,
        "risk_changed": risk_changed,
        "policy_match_delta": len(candidate_rules) - len(baseline_rules),
        "baseline_only_rules": baseline_only,
        "candidate_only_rules": candidate_only,
    }


def _parse_sources(payload: dict[str, Any]) -> tuple[ContextSource, ...]:
    raw_sources = payload.get("sources")
    if raw_sources is None:
        content = str(payload.get("source_content") or "")
        if not content:
            return ()
        raw_sources = [
            {
                "source_type": str(payload.get("source_type") or "external_context"),
                "source_id": str(payload.get("source_id") or "simulated-source"),
                "content": content,
                "trust_level": str(payload.get("trust_level") or "untrusted"),
            }
        ]

    if not isinstance(raw_sources, list):
        raise ValueError("sources must be a list.")

    sources: list[ContextSource] = []
    for index, item in enumerate(raw_sources, start=1):
        if not isinstance(item, dict):
            raise ValueError("each source must be an object.")
        content = str(item.get("content") or "")
        if not content:
            continue
        sources.append(
            ContextSource(
                source_type=str(item.get("source_type") or "external_context"),
                source_id=str(item.get("source_id") or f"source-{index}"),
                content=content,
                trust_level=str(item.get("trust_level") or "untrusted"),
            )
        )
    return tuple(sources)


def _parse_taints(payload: dict[str, Any]) -> tuple[Taint, ...]:
    raw_taints = payload.get("taints", [])
    if raw_taints in (None, ""):
        return ()
    if not isinstance(raw_taints, list):
        raise ValueError("taints must be a list.")

    taints: list[Taint] = []
    for item in raw_taints:
        if not isinstance(item, dict):
            raise ValueError("each taint must be an object.")
        taints.append(
            Taint(
                kind=str(item.get("kind") or "secret"),
                source=str(item.get("source") or "simulator"),
                detail=str(item.get("detail") or "simulated taint"),
                risk=_parse_risk(item.get("risk") or "critical"),
            )
        )
    return tuple(taints)


def _parse_json_object(value: Any, field: str) -> dict[str, Any]:
    if value in (None, ""):
        return {}
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{field} must be a JSON object.") from exc
        if isinstance(parsed, dict):
            return parsed
    raise ValueError(f"{field} must be a JSON object.")


def _parse_risk(value: Any) -> Risk:
    try:
        return Risk(str(value))
    except ValueError as exc:
        raise ValueError(f"unknown taint risk: {value}") from exc


def _detection_payload(detection: Detection) -> dict[str, str]:
    return {
        "attack_type": detection.attack_type,
        "risk": detection.risk.value,
        "source_id": detection.source_id,
        "evidence": detection.evidence,
        "reason": detection.reason,
    }


def _policy_match_payload(match: PolicyMatch) -> dict[str, str]:
    return {
        "rule_id": match.rule_id,
        "decision": match.decision.value,
        "risk": match.risk.value,
        "reason": match.reason,
    }


def _taint_payload(taint: Taint) -> dict[str, str]:
    return {
        "kind": taint.kind,
        "source": taint.source,
        "detail": taint.detail,
        "risk": taint.risk.value,
    }
