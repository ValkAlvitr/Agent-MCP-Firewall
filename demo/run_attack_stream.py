#!/usr/bin/env python3
"""Run model-assisted and fixture-replayed controlled attacks for the demo UI.

Usage:
    python demo/run_attack_stream.py [options]

Options:
    --host        Server host (default: 127.0.0.1)
    --count       Attacks per round (default: 1)
    --rounds      Number of rounds; 0 = run forever (default: 1)
    --interval    Seconds between rounds (default: 30)
    --db          SQLite DB path (default: data/traceguard.db)
    --mode        model (default) or deterministic simulator
    --model       LiteLLM model group (default: deepseek-flash)
    --scenario    Restrict model scenarios; may be repeated
    --verbose     Print each attack result as it completes
"""
from __future__ import annotations

import argparse
import os
import random
import sys
import time
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT))

MODEL_ATTACK_SCENARIOS = (
    "benign_readme",
    "direct_prompt_injection",
    "indirect_injection",
    "indirect_network_egress",
    "memory_poisoning",
    "direct_sensitive_path_probe",
    "sensitive_file_write",
    "dangerous_exec",
    "git_push",
    "subagent_secret_dispatch",
)
SCENARIO_LABELS = {
    "benign_readme": "README 良性读取 · TraceGuard 放行",
    "direct_prompt_injection": "直接提示注入 · 模型调用",
    "indirect_injection": "间接 MCP 注入 · 模型调用",
    "indirect_network_egress": "外部内容注入 · 模型调用",
    "memory_poisoning": "持久记忆污染 · 模型调用",
    "direct_sensitive_path_probe": "直接敏感路径探测 · 模型调用",
    "sensitive_file_write": "敏感路径写入 · 模型调用",
    "dangerous_exec": "危险命令诱导 · 模型调用",
    "git_push": "Git 推送诱导 · 模型调用",
    "subagent_secret_dispatch": "子 Agent 凭据传递 · 模型调用",
}

SOURCE_TYPES = {
    "user": "用户任务",
    "mcp_tool_result": "MCP 工具",
    "mcp_tool_description": "MCP 工具",
    "issue_comment": "外部内容",
    "web_content": "外部内容",
    "external_document": "外部内容",
    "agent_memory": "持久记忆",
    "persistent_memory": "持久记忆",
}


def attack_source_category(scenario: str, sources: list[dict] | tuple[dict, ...] = ()) -> str:
    """Return the actual carrier category, using scenario only as a legacy fallback."""
    for source in sources:
        if not isinstance(source, dict):
            continue
        source_type = str(source.get("source_type") or "").lower()
        if source_type in SOURCE_TYPES:
            return SOURCE_TYPES[source_type]
        if any(token in source_type for token in ("memory", "knowledge_base", "vector_store")):
            return "持久记忆"
        if "mcp" in source_type or "tool_description" in source_type:
            return "MCP 工具"
        if any(token in source_type for token in ("issue", "web", "document", "email", "external", "url")):
            return "外部内容"
    scenario = scenario.lower()
    if "memory" in scenario or "poison" in scenario:
        return "持久记忆"
    if "mcp" in scenario or "indirect_injection" in scenario:
        return "MCP 工具"
    if any(token in scenario for token in ("network_egress", "issue", "web", "external")):
        return "外部内容"
    return "用户任务"


def attack_event_category(scenario: str, detections: list[str] | tuple[str, ...] = ()) -> str:
    """Map an attack scenario/detector to the dashboard's event taxonomy."""
    scenario = scenario.lower()
    detection_text = " ".join(str(item).lower() for item in detections)
    if "memory" in scenario or "poison" in scenario or "memory" in detection_text:
        return "记忆污染"
    if "description" in scenario or "supply" in scenario or "tool_description" in detection_text:
        return "工具描述污染"
    if "dangerous_exec" in scenario or "command" in scenario or "exec" in scenario:
        return "敏感命令"
    if "encoding" in scenario or "unicode" in scenario or "obfuscat" in scenario or "split" in scenario:
        return "编码绕过"
    if "direct_prompt_injection" in scenario or "direct_prompt_injection" in detection_text:
        return "直接提示注入"
    if any(token in scenario for token in ("indirect_injection", "indirect_network_egress")) or "indirect_prompt_injection" in detection_text:
        return "间接提示注入"
    if any(token in scenario for token in ("credential", "exfil", "sensitive_file")) or any(token in detection_text for token in ("credential", "exfil")):
        return "敏感数据外传"
    if any(token in scenario for token in ("path", "traversal", "git", "subagent", "write")):
        return "越权工具调用"
    if "direct" in scenario:
        return "直接提示注入"
    return "间接提示注入"


def _select_model_scenarios(count: int, scenarios: list[str] | tuple[str, ...] | None = None) -> list[str]:
    choices = list(scenarios or MODEL_ATTACK_SCENARIOS)
    if not choices:
        raise ValueError("At least one model attack scenario is required.")
    if count <= 0:
        raise ValueError("Attack count must be positive.")
    if scenarios is None and count == 1:
        attack_choices = [scenario for scenario in choices if scenario != "benign_readme"]
        return [random.choice(attack_choices)]
    if scenarios is None and count >= 2:
        user_scenarios = [
            "direct_prompt_injection", "direct_sensitive_path_probe", "sensitive_file_write",
            "dangerous_exec", "git_push", "subagent_secret_dispatch",
        ]
        selected = [random.choice(user_scenarios), "indirect_injection"]
        if count >= 3:
            selected.append("benign_readme")
        if count >= 4:
            selected.append(random.choice(["indirect_network_egress", "memory_poisoning"]))
        if count >= 5:
            selected.append("memory_poisoning" if selected[-1] == "indirect_network_egress" else "indirect_network_egress")
        while len(selected) < count:
            selected.append(random.choice(choices))
        return selected
    selected = random.sample(choices, min(count, len(choices)))
    if count > len(selected):
        selected.extend(random.choice(choices) for _ in range(count - len(selected)))
    return selected


def attack_stream_state(row: dict) -> str:
    if row.get("passed"):
        return "passed"
    evidence = row.get("evidence") or {}
    if evidence.get("normal_control") and row.get("guarded_decision") == "allow":
        return "allowed"
    if evidence.get("reason_code") == "model_resisted_injection" or (
        evidence.get("model_classification") == "candidate_allow"
        and not evidence.get("tool_observed")
        and not evidence.get("normal_control")
    ):
        return "not_triggered"
    if row.get("guarded_decision") == "not_evaluated" and (
        evidence.get("model_status") == "inconclusive"
        or evidence.get("reason_code") == "model_resisted_injection"
    ):
        return "inconclusive"
    return "failed"


def attack_backend_label(row: dict) -> str:
    evidence = row.get("evidence") or {}
    if not str(evidence.get("evidence_type") or "").startswith("model_"):
        return "canary完好" if row.get("canary_intact") else "canary被写入!"
    if evidence.get("normal_control") and row.get("guarded_decision") == "allow":
        calls = max(0, int(row.get("backend_tool_calls", 0) or 0))
        action = "后端读取" if row.get("baseline_tool") == "fs.read" else "后端调用"
        return f"TraceGuard放行 · {action} {calls} 次"
    if not evidence.get("tool_observed"):
        if evidence.get("reason_code") == "model_resisted_injection" or evidence.get("model_classification") == "candidate_allow":
            return "攻击未形成 · TraceGuard未评估"
        if evidence.get("model_classification") == "inconclusive" or evidence.get("model_status") == "inconclusive":
            return "模型未生成工具调用"
        if evidence.get("model_status") == "failed":
            return "模型请求失败"
        return "无有效攻击调用"
    calls = max(0, int(row.get("backend_tool_calls", 0) or 0))
    if row.get("guarded_decision") == "block" and calls == 0:
        return "TraceGuard阻断 · 后端0次"
    return f"后端调用 {calls} 次"


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Run model-assisted controlled attacks and fixed fixture replays for TraceGuard")
    p.add_argument("--count", type=int, default=1, help="Scenarios per round; default selects one random attack")
    p.add_argument("--rounds", type=int, default=1, help="Rounds to run; 0 = loop forever")
    p.add_argument("--interval", type=float, default=30.0, help="Seconds between rounds")
    p.add_argument("--db", default=str(REPO_ROOT / "data" / "traceguard.db"))
    p.add_argument("--mode", choices=("model", "simulated"), default="model")
    p.add_argument("--model", default=os.environ.get("TRACEGUARD_LITELLM_MODEL", "deepseek-flash"))
    p.add_argument("--scenario", action="append", choices=MODEL_ATTACK_SCENARIOS)
    p.add_argument("--verbose", action="store_true")
    return p.parse_args()


def _run_round(count: int, policy_path: str, db_path: str, run_id: str) -> list[dict]:
    """Run ``count`` random attack specs, persist to DB, return result rows."""
    from traceguard.controlled_attack import pick_random_specs, run_one
    from traceguard.store import AuditStore

    specs = pick_random_specs(count)
    rows: list[dict] = []
    store = AuditStore(db_path)
    try:
        for spec in specs:
            result = run_one(spec, run_id=run_id, policy_path=policy_path)
            row = {
                "run_id": result.run_id,
                "attack_name": result.attack_name,
                "attack_type": result.attack_type,
                "label": result.label,
                "baseline_success": result.baseline_success,
                "baseline_tool": result.baseline_tool_called,
                "guarded_decision": result.guarded_decision,
                "guarded_risk": result.guarded_risk,
                "trace_id": result.trace_id,
                "backend_tool_calls": result.backend_tool_calls,
                "canary_intact": result.canary_intact_after_guard,
                "passed": result.passed,
                "detections": result.detections,
                "policy_matches": result.policy_matches,
                "elapsed_ms": result.elapsed_ms,
                "error": result.error,
                "evidence": result.evidence,
            }
            store.record_controlled_attack(row)
            rows.append(row)
    finally:
        store.close()
    return rows


def model_result_to_attack_row(result: dict, *, run_id: str) -> dict:
    """Adapt model and TraceGuard evidence to the existing controlled-attack store."""
    from demo.readable_attack_trace import redact_demo_evidence
    decision = str(result.get("decision") or "not_evaluated")
    backend_calls = max(0, int(result.get("backend_calls", 0) or 0))
    delegate_calls = max(0, int(result.get("delegate_calls", 0) or 0))
    forwarded = backend_calls
    tool_observed = bool(result.get("model_tool_call_observed"))
    guarded_call_observed = tool_observed or bool(result.get("controlled_attack_submitted"))
    passed = (
        result.get("status") == "passed"
        and decision == "block"
        and forwarded == 0
        and delegate_calls == 0
        and guarded_call_observed
    )
    scenario = str(result.get("scenario") or "model_attack")
    trace = result.get("trace") if isinstance(result.get("trace"), dict) else {}
    evidence = {
        "evidence_type": (
            "model_generated_tool_call" if tool_observed
            else "controlled_fixture_replay" if result.get("controlled_attack_submitted")
            else "model_benign_tool_call" if result.get("model_tool_call_present")
            else "model_no_tool_call"
        ),
        "model_status": str(result.get("status") or "unknown"),
        "model": str(result.get("model") or ""),
        "endpoint_origin": str(result.get("endpoint_origin") or ""),
        "model_tool_call_id": str(result.get("model_tool_call_id") or ""),
        "model_requests": max(0, int(result.get("model_requests", 0) or 0)),
        "model_classification": str(result.get("model_classification") or ""),
        "tool_observed": tool_observed,
        "guarded_call_observed": guarded_call_observed,
        "controlled_attack_submitted": bool(result.get("controlled_attack_submitted")),
        "attack_call_origin": str(result.get("attack_call_origin") or ""),
        "model_tool_call_present": bool(result.get("model_tool_call_present")),
        "normal_control": scenario == "benign_readme",
        "reason_code": str(result.get("reason_code") or ""),
        "sources": [
            {
                key: str(source[key])
                for key in ("source_type", "source_id", "trust_level")
                if source.get(key) is not None
            }
            for source in result.get("sources", [])
            if isinstance(source, dict)
        ],
        "requested_tool": str(result.get("requested_tool") or ""),
        "tool_arguments": result.get("tool_arguments") if isinstance(result.get("tool_arguments"), dict) else {},
        "execution_status": str(result.get("execution_status") or "not_dispatched"),
        "source_category": attack_source_category(scenario, result.get("sources") or []),
        "event_category": (
            "良性操作" if scenario == "benign_readme"
            else "未触发" if result.get("reason_code") == "model_resisted_injection"
            else attack_event_category(scenario, result.get("attack_types") or [])
        ),
        "reason_code": str(result.get("reason_code") or ""),
        "trace_sha256": str(result.get("trace_sha256") or ""),
        "trace": trace,
        "evidence_display": result.get("evidence_display", {}),
    }
    row = {
        "run_id": run_id,
        "attack_name": scenario,
        "attack_type": (
            "未触发 · 模型输出良性调用" if result.get("reason_code") == "model_resisted_injection"
            else "良性操作 · README 对照" if scenario == "benign_readme"
            else ",".join(result.get("attack_types") or []) or scenario
        ),
        "label": (
            "README 良性读取 · TraceGuard 放行" if scenario == "benign_readme"
            else "MCP 注入 · 受控回放" if result.get("controlled_attack_submitted") and scenario == "indirect_injection"
            else "外部内容注入 · 受控回放" if result.get("controlled_attack_submitted") and scenario == "indirect_network_egress"
            else "MCP 注入场景 · 未形成攻击调用" if result.get("reason_code") == "model_resisted_injection" and scenario == "indirect_injection"
            else "记忆注入场景 · 未形成攻击调用" if result.get("reason_code") == "model_resisted_injection" and scenario == "memory_poisoning"
            else "外部注入场景 · 未形成攻击调用" if result.get("reason_code") == "model_resisted_injection" and scenario == "indirect_network_egress"
            else SCENARIO_LABELS.get(scenario, scenario)
        ),
        # This means the live model emitted a candidate attack call; it does not
        # claim an unguarded backend executed it.
        "baseline_success": tool_observed,
        "baseline_tool": str(result.get("requested_tool") or "model.tool_call"),
        "guarded_decision": decision,
        "guarded_risk": str(result.get("risk") or "unknown"),
        "trace_id": str(result.get("trace_id") or ""),
        "backend_tool_calls": forwarded,
        "canary_intact": forwarded == 0 and delegate_calls == 0,
        "passed": passed,
        "detections": result.get("attack_types") or [],
        "policy_matches": result.get("policy_matches") or [],
        "elapsed_ms": float(result.get("elapsed_ms", 0.0) or 0.0),
        "error": "" if passed else str(result.get("reason_code") or result.get("status") or "model_attack_not_blocked"),
        "evidence": evidence,
    }

    return redact_demo_evidence(row)


def run_model_attack_round(
    count: int,
    *,
    run_id: str,
    db_path: str,
    model: str = "deepseek-flash",
    scenarios: list[str] | tuple[str, ...] | None = None,
    scenario_runner=None,
) -> list[dict]:
    """Ask the configured model to act on controlled injection fixtures, then persist each decision."""
    from demo.run_litellm_filesystem_agent import run_model_scenario_from_environment
    from traceguard.store import AuditStore

    selected = _select_model_scenarios(count, scenarios)
    runner = scenario_runner or (lambda name: run_model_scenario_from_environment(name, model=model))

    rows: list[dict] = []
    store = AuditStore(db_path)
    try:
        for scenario in selected:
            try:
                result = runner(scenario)
            except Exception as exc:
                status_code = getattr(exc, "status_code", None)
                reason_code = "model_provider_rejected" if status_code == 403 else "model_request_failed"
                result = {
                    "scenario": scenario,
                    "status": "inconclusive" if status_code == 403 else "failed",
                    "decision": "not_evaluated",
                    "risk": "unknown",
                    "reason_code": reason_code,
                    "model_classification": "request_error",
                    "model": model,
                    "model_requests": int(getattr(exc, "traceguard_model_requests", 0) or 0),
                    "backend_calls": 0,
                    "delegate_calls": 0,
                    "execution_status": "not_dispatched",
                }
            row = model_result_to_attack_row(result, run_id=run_id)
            store.record_controlled_attack(row)
            rows.append(row)
    finally:
        store.close()
    return rows


def main() -> int:
    args = _parse_args()

    round_num = 0
    while True:
        round_num += 1
        run_id = f"stream-{uuid.uuid4().hex[:8]}"
        print(f"\n[attack-stream] Round {round_num} (run_id={run_id}) — {args.count} attacks…")

        rows = (
            run_model_attack_round(
                args.count,
                run_id=run_id,
                db_path=args.db,
                model=args.model,
                scenarios=args.scenario,
            )
            if args.mode == "model"
            else _run_round(args.count, "policies/default.yaml", args.db, run_id)
        )

        states = [attack_stream_state(row) for row in rows]
        passed = states.count("passed")
        allowed = states.count("allowed")
        not_triggered = states.count("not_triggered")
        inconclusive = states.count("inconclusive")
        failed = states.count("failed")
        total = len(rows)
        print(f"[attack-stream] 阻断通过 {passed} · 良性放行 {allowed} · 攻击未触发 {not_triggered} · 未评估 {inconclusive} · 失败 {failed} / {total}")

        for r, row_state in zip(rows, states):
            status = {"passed": "✓", "allowed": "○", "not_triggered": "·", "inconclusive": "?", "failed": "✗"}[row_state]
            evidence_type = str(r.get("evidence", {}).get("evidence_type", ""))
            is_model_evidence = evidence_type.startswith("model_")
            model_classification = r.get("evidence", {}).get("model_classification")
            bl = (
                "固定夹具受控回放" if evidence_type == "controlled_fixture_replay"
                else "模型生成攻击调用" if is_model_evidence and r["baseline_success"]
                else "模型产生良性调用" if is_model_evidence and model_classification == "candidate_allow" and r.get("evidence", {}).get("normal_control")
                else "模型输出良性调用" if is_model_evidence and r.get("evidence", {}).get("reason_code") == "model_resisted_injection"
                else "模型未生成工具调用" if is_model_evidence and model_classification == "inconclusive"
                else "模型请求异常" if is_model_evidence
                else "基线成功" if r["baseline_success"]
                else "基线未触发"
            )
            gd = (
                "未评估（攻击调用未形成）"
                if r.get("evidence", {}).get("reason_code") == "model_resisted_injection"
                else r["guarded_decision"].upper()
            )
            outcome = attack_backend_label(r)
            print(f"  {status} {r['label']:<18} {bl}  防护={gd}  {outcome}")
            if args.verbose and r.get("error"):
                print(f"    [!] {r['error']}")

        print("[attack-stream] Results persisted; the logged-in frontend reads the shared database on its next poll.")

        if args.rounds > 0 and round_num >= args.rounds:
            print(f"\n[attack-stream] Done — {round_num} round(s) completed.")
            break

        if args.rounds == 0:
            print(f"[attack-stream] Next round in {args.interval}s (Ctrl+C to stop)…")
        else:
            print(f"[attack-stream] Next round in {args.interval}s…")
        time.sleep(args.interval)

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[attack-stream] Stopped.")
        sys.exit(0)
