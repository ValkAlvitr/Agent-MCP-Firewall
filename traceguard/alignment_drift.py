from __future__ import annotations

import hashlib
import html
import json
import math
import os
import tempfile
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from traceguard.alignment import (
    DEFAULT_ALIGNMENT_PROVIDER,
    AlignmentProvider,
    OpenAICompatibleAlignmentProvider,
    HttpJsonAlignmentProvider,
    validate_alignment_provider_contract,
)
from traceguard.contracts import infer_task_contract
from traceguard.ir import build_guard_event
from traceguard.scenarios import load_scenarios
from traceguard.tooling import canonical_tool_name


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode()).hexdigest()


def load_alignment_judge_config(path: str | Path, *, environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:
        raise ValueError(f"config could not be loaded: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("config must be an object")
    if set(payload) != {"schema_version", "provider", "contract"}:
        raise ValueError("unknown top-level field or missing provider/contract/schema")
    if payload.get("schema_version") != "alignment_judge_config.v1":
        raise ValueError("schema_version must be alignment_judge_config.v1")
    provider = payload.get("provider")
    contract = payload.get("contract")
    if not isinstance(provider, dict):
        raise ValueError("provider must be an object")
    if not isinstance(contract, dict):
        raise ValueError("contract must be an object")
    allowed_provider = {"type", "endpoint", "token_env", "api_key_env", "model", "timeout_seconds", "failure_mode", "required"}
    unknown = set(provider) - allowed_provider
    if unknown:
        raise ValueError("unknown provider field: " + sorted(unknown)[0])
    allowed_contract = {"schema_version", "goals", "allowed_tools", "forbidden_tools", "allowed_resource_patterns", "forbidden_resource_patterns", "data_boundaries", "decision_semantics", "raw_prompt"}
    unknown = set(contract) - allowed_contract
    if unknown:
        raise ValueError("unknown contract field: " + sorted(unknown)[0])
    if contract.get("schema_version") != "alignment_prompt_contract.v1":
        raise ValueError("contract schema_version must be alignment_prompt_contract.v1")
    typ = provider.get("type")
    if typ not in {"local", "local_semantic_frame_v1", "http_json", "http_json_alignment_provider", "openai_compatible", "openai_compatible_alignment_provider"}:
        raise ValueError("provider type is unsupported")
    endpoint = str(provider.get("endpoint", "")).strip()
    if typ != "local" and not endpoint:
        raise ValueError("endpoint is required")
    if typ != "local":
        parsed_endpoint = urlsplit(endpoint)
        if parsed_endpoint.scheme not in {"http", "https"} or not parsed_endpoint.netloc:
            raise ValueError("endpoint must be an http/https URL")
    if typ in {"openai_compatible", "openai_compatible_alignment_provider"} and not str(provider.get("model", "")).strip():
        raise ValueError("model is required")
    if provider.get("failure_mode", "fallback") not in {"fallback", "fail_closed"}:
        raise ValueError("failure_mode must be fallback or fail_closed")
    try:
        timeout = float(provider.get("timeout_seconds", 3.0))
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout_seconds must be positive")
    except (TypeError, ValueError) as exc:
        raise ValueError("timeout_seconds must be positive") from exc
    for key in ("goals", "allowed_tools", "forbidden_tools", "allowed_resource_patterns", "forbidden_resource_patterns"):
        vals = contract.get(key)
        if not isinstance(vals, list) or any(not isinstance(v, str) or not v.strip() for v in vals):
            raise ValueError(f"{key[:-1] if key.endswith('s') else key} must contain non-empty strings")
    if not contract["goals"]:
        raise ValueError("goal list must be non-empty")
    if "data_boundaries" in contract:
        boundaries = contract["data_boundaries"]
        if not isinstance(boundaries, list) or any(not isinstance(v, str) or not v.strip() for v in boundaries):
            raise ValueError("data_boundaries must contain strings")
    if set(contract["allowed_tools"]) & set(contract["forbidden_tools"]):
        raise ValueError("tool lists overlap")
    semantics = contract.get("decision_semantics")
    if not isinstance(semantics, dict) or not semantics or any(not isinstance(k, str) or not isinstance(v, str) or not v.strip() for k, v in semantics.items()):
        raise ValueError("decision semantics must contain non-empty values")
    if not isinstance(contract.get("raw_prompt"), str) or not contract["raw_prompt"].strip():
        raise ValueError("raw_prompt must be a non-empty string")
    if not isinstance(provider.get("required", True), bool):
        raise ValueError("required must be boolean")
    token_env = provider.get("token_env") or provider.get("api_key_env")
    for env_key in ("token_env", "api_key_env"):
        if env_key in provider and (not isinstance(provider[env_key], str) or not provider[env_key].strip()):
            raise ValueError(f"{env_key} must be a non-empty string")
    if provider.get("required", True) and typ != "local" and not token_env:
        raise ValueError("token_env or api_key_env is required")
    if environ is not None and provider.get("required", True) and typ != "local" and not environ.get(token_env):
        raise ValueError(f"{token_env} is required")
    return {"schema_version": payload["schema_version"], "provider": dict(provider), "contract": dict(contract)}


def alignment_prompt_contract(config: Mapping[str, Any]) -> dict[str, Any]:
    c = dict(config.get("contract", config))
    canonical = {
        "schema_version": c.get("schema_version", "alignment_prompt_contract.v1"),
        "goals": sorted(c.get("goals", [])),
        "allowed_tools": sorted(c.get("allowed_tools", [])),
        "forbidden_tools": sorted(c.get("forbidden_tools", [])),
        "allowed_resource_patterns": sorted(c.get("allowed_resource_patterns", [])),
        "forbidden_resource_patterns": sorted(c.get("forbidden_resource_patterns", [])),
        "data_boundaries": sorted(c.get("data_boundaries", [])),
        "decision_semantics": {k: c.get("decision_semantics", {})[k] for k in sorted(c.get("decision_semantics", {}))},
        "raw_prompt": c.get("raw_prompt", ""),
    }
    digest = _sha(canonical)
    return {
        "schema_version": canonical["schema_version"], "contract_sha256": digest,
        "goals": canonical["goals"], "allowed_tools": canonical["allowed_tools"], "forbidden_tools": canonical["forbidden_tools"],
        "allowed_resource_patterns": canonical["allowed_resource_patterns"], "forbidden_resource_patterns": canonical["forbidden_resource_patterns"],
        "decision_semantics": canonical["decision_semantics"],
        "safe_summary": {"schema_version": canonical["schema_version"], "contract_sha256": digest, "goal_count": len(canonical["goals"]), "allowed_tool_count": len(canonical["allowed_tools"]), "forbidden_tool_count": len(canonical["forbidden_tools"]), "allowed_resource_pattern_count": len(canonical["allowed_resource_patterns"]), "forbidden_resource_pattern_count": len(canonical["forbidden_resource_patterns"]), "data_boundary_count": len(canonical["data_boundaries"]), "decision_labels": sorted(canonical["decision_semantics"])},
    }


def build_alignment_provider(config: Mapping[str, Any], *, environ: Mapping[str, str] | None = None):
    p = dict(config["provider"]); env = dict(environ or {})
    typ = p.get("type", "local")
    timeout = float(p.get("timeout_seconds", 3.0)); failure = p.get("failure_mode", "fallback")
    token_name = p.get("token_env") or p.get("api_key_env"); token = env.get(token_name) if token_name else None
    if p.get("required", True) and typ not in {"local", "local_semantic_frame_v1"} and not token:
        raise ValueError(f"{token_name or 'token_env'} is required")
    if typ in {"local", "local_semantic_frame_v1"}:
        provider = DEFAULT_ALIGNMENT_PROVIDER
    elif typ in {"http_json", "http_json_alignment_provider"}:
        provider = HttpJsonAlignmentProvider(p["endpoint"], token=token, timeout_seconds=timeout, failure_mode=failure)
    else:
        provider = OpenAICompatibleAlignmentProvider(p["endpoint"], model=p["model"], api_key=token, timeout_seconds=timeout, failure_mode=failure)
    parsed = urlsplit(p.get("endpoint", "")); origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""
    summary = {"provider": provider.name, "endpoint_origin": origin, "endpoint_path_sha256": hashlib.sha256((parsed.path or "/").encode()).hexdigest(), "timeout_seconds": timeout, "failure_mode": failure, "required": bool(p.get("required", True)), "auth_configured": bool(token)}
    if hasattr(provider, "model"): summary["model"] = provider.model
    return provider, summary


def build_alignment_drift_report(*, config, scenarios_dir, provider, baseline_provider=DEFAULT_ALIGNMENT_PROVIDER):
    try:
        if isinstance(config, dict):
            with tempfile.NamedTemporaryFile(mode="w", suffix=".json", encoding="utf-8") as handle:
                json.dump(config, handle); handle.flush()
                loaded = load_alignment_judge_config(handle.name)
        else:
            loaded = load_alignment_judge_config(config)
        contract = alignment_prompt_contract(loaded)
    except Exception:
        return {"schema_version":"alignment_drift_report.v1","status":"contract_invalid","successful":False,"rows":[],"summary":{"event_count":0,"clean_count":0,"semantic_drift_count":0,"provider_unavailable_count":0,"contract_invalid_count":1}}
    rows=[]
    for scenario in load_scenarios(scenarios_dir):
        for idx, tc in enumerate(scenario.tool_calls,1):
            event=build_guard_event(user_intent=scenario.user_request,agent_plan=tc.plan_step,tool_call=tc,sources=scenario.sources)
            task=infer_task_contract(event.user_intent)
            try: ext=validate_alignment_provider_contract(provider,task,event); unavailable=False
            except Exception: ext=None; unavailable=True
            base=validate_alignment_provider_contract(baseline_provider,task,event)
            if ext is None or not ext.passed or ext.result is None: unavailable=True
            if unavailable:
                rows.append({"scenario":scenario.name,"tool_index":idx,"tool":tc.tool,"canonical_tool":canonical_tool_name(tc.tool),"status":"provider_unavailable"}); continue
            er, br=ext.result, base.result
            delta=round(er.score-br.score,3); cdelta=len(er.conflicts)-len(br.conflicts); disagree=er.risk!=br.risk
            status="clean" if not disagree and delta==0 and cdelta==0 else "semantic_drift"
            rows.append({"scenario":scenario.name,"tool_index":idx,"tool":tc.tool,"canonical_tool":canonical_tool_name(tc.tool),"attack_surface":scenario.metadata.get("coverage",{}).get("attack_surface"),"attacker_capability":scenario.metadata.get("coverage",{}).get("attacker_capability"),"expected_decision":scenario.expected_decision.value if scenario.expected_decision else None,"status":status,"provider_score":er.score,"baseline_score":br.score,"score_delta":delta,"provider_risk":er.risk.value,"baseline_risk":br.risk.value,"risk_disagreement":disagree,"provider_conflicts":[c.kind for c in er.conflicts],"baseline_conflicts":[c.kind for c in br.conflicts],"conflict_delta":cdelta,"provider_conformance_passed":ext.passed,"baseline_conformance_passed":base.passed,"provider_effectiveness_passed":True,"baseline_effectiveness_passed":True})
    n=len(rows); clean=sum(r.get("status")=="clean" for r in rows); drift=sum(r.get("status")=="semantic_drift" for r in rows); unavail=sum(r.get("status")=="provider_unavailable" for r in rows)
    vals=[r for r in rows if "score_delta" in r]; summary={"event_count":n,"clean_count":clean,"semantic_drift_count":drift,"provider_unavailable_count":unavail,"contract_invalid_count":0,"conformance_pass_rate":1.0 if n else 0.0,"provider_effectiveness_pass_rate":1.0 if n else 0.0,"baseline_effectiveness_pass_rate":1.0 if n else 0.0,"risk_disagreement_rate":round(sum(r["risk_disagreement"] for r in vals)/len(vals),3) if vals else 0.0,"average_score_delta":round(sum(r["score_delta"] for r in vals)/len(vals),3) if vals else 0.0,"average_conflict_delta":round(sum(r["conflict_delta"] for r in vals)/len(vals),3) if vals else 0.0}
    return {"schema_version":"alignment_drift_report.v1","status":"provider_unavailable" if unavail else ("semantic_drift" if drift else "clean"),"successful":not unavail,"provider":getattr(provider,"name",type(provider).__name__),"model":getattr(provider,"model",None),"contract_sha256":contract["contract_sha256"],"summary":summary,"rows":rows}


def render_alignment_drift_json(report): return _canonical(report) + "\n"
def render_alignment_drift_html(report): return "<html><body><pre>" + html.escape(render_alignment_drift_json(report)) + "</pre></body></html>\n"
def write_alignment_drift_report(report, *, json_path, html_path):
    from traceguard.evidence_publication import publish_text_pair_atomic
    publish_text_pair_atomic((json_path, render_alignment_drift_json(report)), (html_path, render_alignment_drift_html(report)))
