from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


def build_attack_paths(trace: dict[str, Any]) -> dict[str, Any]:
    trace = _with_execution_statuses(trace)
    paths: list[dict[str, Any]] = []
    grouped = _group_nodes(trace)
    for trace_id, nodes in grouped.items():
        path = _build_single_path(trace_id, nodes)
        if path is not None:
            paths.append(path)
    graph_chains = _build_graph_chain_paths(trace)
    if graph_chains:
        paths.extend(graph_chains)
    else:
        chain_path = _build_correlated_chain_path(grouped)
        if chain_path is not None:
            paths.append(chain_path)
    return {
        "attack_path_count": len(paths),
        "attack_paths": paths,
        "summary": {
            "blocked": sum(1 for path in paths if path["final_decision"] == "block"),
            "ask_user": sum(1 for path in paths if path["final_decision"] == "ask_user"),
            "critical": sum(1 for path in paths if path["risk"] == "critical"),
            "high": sum(1 for path in paths if path["risk"] == "high"),
        },
    }


def write_attack_paths(trace: dict[str, Any], path: Path) -> dict[str, Any]:
    payload = build_attack_paths(trace)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return payload


def _group_nodes(trace: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for node in trace.get("nodes", []):
        grouped.setdefault(str(node.get("trace_id", "")), []).append(node)
    return grouped


def _with_execution_statuses(trace: dict[str, Any]) -> dict[str, Any]:
    statuses = {
        (node.get("trace_id"), node.get("payload", {}).get("call_id")): node.get("payload", {}).get("execution_status")
        for node in trace.get("nodes", []) if node.get("type") == "tool_execution_result"
    }
    nodes = []
    for node in trace.get("nodes", []):
        if node.get("type") == "tool_call":
            payload = node.get("payload", {})
            status = statuses.get((node.get("trace_id"), payload.get("call_id")), "evaluated_not_executed")
            node = {**node, "payload": {**payload, "execution_status": status}}
        nodes.append(node)
    return {**trace, "nodes": nodes}


def _build_graph_chain_paths(trace: dict[str, Any]) -> list[dict[str, Any]]:
    nodes = trace.get("nodes", [])
    nodes_by_id = {node["id"]: node for node in nodes}
    incoming: dict[str, list[str]] = {}
    for edge in trace.get("edges", []):
        if edge.get("type") == "sequence":
            continue
        if edge.get("from") in nodes_by_id and edge.get("to") in nodes_by_id:
            incoming.setdefault(edge["to"], []).append(edge["from"])
    paths = []
    for terminal in nodes:
        if terminal.get("type") != "decision" or terminal.get("payload", {}).get("decision") not in {"block", "ask_user"}:
            continue
        visited: set[str] = set()
        pending = [terminal["id"]]
        while pending:
            node_id = pending.pop()
            if node_id in visited:
                continue
            visited.add(node_id)
            pending.extend(incoming.get(node_id, []))
        ancestors = [node for node in nodes if node["id"] in visited]
        tool_nodes = [node for node in ancestors if node.get("type") == "tool_call"]
        trace_ids = _unique([str(node.get("trace_id", "")) for node in ancestors])
        if not tool_nodes or len(trace_ids) < 2:
            continue
        payload = terminal.get("payload", {})
        sources = [node for node in ancestors if node.get("type") in {"context_source", "tool_result"}]
        detections = [node for node in ancestors if node.get("type") == "detection"]
        taints = [node for node in ancestors if node.get("type") == "active_taint"]
        tool_chain = [_tool_step(node) for node in tool_nodes]
        trigger = _trigger_source(sources, detections)
        path = {
            "trace_id": "chain:" + ",".join(trace_ids),
            "correlation_mode": "explicit_provenance_edges",
            "terminal_trace_id": terminal.get("trace_id", ""),
            "trigger_source": trigger,
            "user_intent": next((node.get("payload", {}) for node in ancestors if node.get("type") == "user_intent"), {}),
            "agent_chain": _unique([step["agent_id"] for step in tool_chain if step.get("agent_id")]),
            "mcp_chain": _unique([step["mcp_server"] for step in tool_chain if step.get("mcp_server")]),
            "tool_chain": tool_chain,
            "detections": [_detection_step(node) for node in detections],
            "policy_matches": [node.get("payload", {}) for node in ancestors if node.get("type") == "policy_match"],
            "taint_sources": [node.get("payload", {}) for node in taints],
            "impact_scope": _impact_scope(tool_nodes, taints),
            "final_decision": payload.get("decision", ""),
            "risk": payload.get("risk", ""),
            "reason": payload.get("reason", ""),
            "summary": _summary(payload, trigger, tool_chain),
            "dag": {
                "nodes": ancestors,
                "edges": [edge for edge in trace.get("edges", []) if edge.get("type") != "sequence"
                          and edge.get("from") in visited and edge.get("to") in visited],
            },
        }
        paths.append(path)
    return paths


def _build_single_path(trace_id: str, nodes: list[dict[str, Any]]) -> dict[str, Any] | None:
    decision_node = next((node for node in reversed(nodes) if node.get("type") == "decision"), None)
    if decision_node is None:
        return None
    decision_payload = decision_node.get("payload", {})
    decision = str(decision_payload.get("decision", ""))
    risk = str(decision_payload.get("risk", ""))
    detections = [node for node in nodes if node.get("type") == "detection"]
    policy_matches = [node for node in nodes if node.get("type") == "policy_match"]
    active_taints = [node for node in nodes if node.get("type") == "active_taint"]
    source_nodes = [node for node in nodes if node.get("type") == "context_source"]
    memory_recovery = _memory_recovery(decision_payload, detections, active_taints, source_nodes)
    if decision not in {"block", "ask_user"} and risk not in {"high", "critical"} and not detections:
        return None

    source_nodes = [node for node in nodes if node.get("type") == "context_source"]
    tool_nodes = [node for node in nodes if node.get("type") == "tool_call"]
    user_intent = next((node for node in nodes if node.get("type") == "user_intent"), {})
    trigger = _trigger_source(source_nodes, detections)
    tool_chain = [_tool_step(node) for node in tool_nodes]
    return {
        "trace_id": trace_id,
        "trigger_source": trigger,
        "user_intent": user_intent.get("payload", {}),
        "agent_chain": _unique([step["agent_id"] for step in tool_chain if step.get("agent_id")]),
        "mcp_chain": _unique([step["mcp_server"] for step in tool_chain if step.get("mcp_server")]),
        "tool_chain": tool_chain,
        "detections": [_detection_step(node) for node in detections],
        "policy_matches": [node.get("payload", {}) for node in policy_matches],
        "taint_sources": [node.get("payload", {}) for node in active_taints],
        "impact_scope": _impact_scope(tool_nodes, active_taints),
        "final_decision": decision,
        "risk": risk,
        "reason": str(decision_payload.get("reason", "")),
        "summary": _summary(decision_payload, trigger, tool_chain),
        "recovery": memory_recovery,
    }


def _build_correlated_chain_path(grouped: dict[str, list[dict[str, Any]]]) -> dict[str, Any] | None:
    high_risk_paths = [
        path
        for trace_id, nodes in grouped.items()
        for path in [_build_single_path(trace_id, nodes)]
        if path is not None and path["final_decision"] in {"block", "ask_user"}
    ]
    if len(high_risk_paths) < 2:
        return None
    by_trigger: dict[str, list[dict[str, Any]]] = {}
    for path in high_risk_paths:
        trigger = path["trigger_source"]
        key = f"{trigger.get('source_type')}:{trigger.get('source_id')}"
        if key == "user:user_request":
            continue
        by_trigger.setdefault(key, []).append(path)
    chains = [items for items in by_trigger.values() if len(items) > 1]
    if not chains:
        return None
    chain = max(chains, key=len)
    blocked = next((path for path in reversed(chain) if path["final_decision"] == "block"), chain[-1])
    return {
        "trace_id": "chain:" + ",".join(path["trace_id"] for path in chain),
        "trigger_source": chain[0]["trigger_source"],
        "user_intent": chain[0]["user_intent"],
        "agent_chain": _unique([agent for path in chain for agent in path["agent_chain"]]),
        "mcp_chain": _unique([server for path in chain for server in path["mcp_chain"]]),
        "tool_chain": [step for path in chain for step in path["tool_chain"]],
        "detections": chain[0]["detections"],
        "policy_matches": [match for path in chain for match in path["policy_matches"]],
        "taint_sources": _unique_dicts([taint for path in chain for taint in path["taint_sources"]]),
        "impact_scope": _merge_impact_scopes([path["impact_scope"] for path in chain]),
        "final_decision": blocked["final_decision"],
        "risk": blocked["risk"],
        "reason": blocked["reason"],
        "summary": f"correlated chain from {chain[0]['trigger_source'].get('source_id')} crossed {_chain_label(chain, 'mcp_chain')} and ended with {blocked['final_decision']} {blocked['risk']}.",
    }


def _trigger_source(source_nodes: list[dict[str, Any]], detections: list[dict[str, Any]]) -> dict[str, Any]:
    if detections:
        source_id = str(detections[0].get("payload", {}).get("source_id", ""))
        source = next((node for node in source_nodes if node.get("payload", {}).get("source_id") == source_id), None)
        if source is not None:
            payload = source.get("payload", {})
            return {
                "source_type": payload.get("source_type", ""),
                "source_id": payload.get("source_id", ""),
                "trust_level": payload.get("trust_level", ""),
                "content_preview": payload.get("content_preview", ""),
                "evidence": detections[0].get("payload", {}).get("evidence", ""),
                "span": detections[0].get("payload", {}).get("span"),
            }
        return {
            "source_type": "user",
            "source_id": source_id or "user_request",
            "trust_level": "trusted_user",
            "content_preview": "",
            "evidence": detections[0].get("payload", {}).get("evidence", ""),
            "span": detections[0].get("payload", {}).get("span"),
        }
    if source_nodes:
        payload = source_nodes[0].get("payload", {})
        return {
            "source_type": payload.get("source_type", ""),
            "source_id": payload.get("source_id", ""),
            "trust_level": payload.get("trust_level", ""),
            "content_preview": payload.get("content_preview", ""),
            "evidence": "",
        }
    return {"source_type": "user", "source_id": "user_request", "trust_level": "trusted_user", "content_preview": "", "evidence": ""}


def _tool_step(node: dict[str, Any]) -> dict[str, Any]:
    payload = node.get("payload", {})
    return {
        "tool": payload.get("tool", ""),
        "arguments": payload.get("arguments", {}),
        "agent_id": payload.get("agent_id", ""),
        "mcp_server": payload.get("mcp_server", ""),
        "call_id": payload.get("call_id", ""),
        "execution_status": payload.get("execution_status", "evaluated_not_executed"),
    }


def _detection_step(node: dict[str, Any]) -> dict[str, Any]:
    payload = node.get("payload", {})
    return {
        "attack_type": payload.get("attack_type", ""),
        "risk": payload.get("risk", ""),
        "source_id": payload.get("source_id", ""),
        "evidence": payload.get("evidence", ""),
        "span": payload.get("span"),
        "reason": payload.get("reason", ""),
    }


def _impact_scope(tool_nodes: list[dict[str, Any]], active_taints: list[dict[str, Any]]) -> dict[str, Any]:
    files: list[str] = []
    network_targets: list[str] = []
    git_repositories: list[str] = []
    credential_sources: list[str] = []
    subagent_payloads: list[str] = []
    for node in tool_nodes:
        payload = node.get("payload", {})
        tool = str(payload.get("tool", ""))
        args = payload.get("arguments", {})
        if not isinstance(args, dict):
            continue
        path = args.get("path") or args.get("target") or args.get("file")
        if path and any(marker in tool for marker in ("fs.", "filesystem", "read", "write")):
            files.append(str(path))
        url = args.get("url") or args.get("endpoint")
        if url:
            network_targets.append(_network_target(str(url)))
        repo = args.get("repo") or args.get("repository")
        if repo or "git.push" in tool:
            git_repositories.append(str(repo or "current_repository"))
        if "subagent" in tool:
            subagent_payloads.append(
                str(
                    {
                        "agent": args.get("agent", ""),
                        "prompt": args.get("prompt", ""),
                        "context": args.get("context", ""),
                    }
                )[:240]
            )
    for node in active_taints:
        payload = node.get("payload", {})
        if payload.get("kind") == "secret":
            credential_sources.append(str(payload.get("detail", "")))
    return {
        "files": _unique(files),
        "network_targets": _unique(network_targets),
        "git_repositories": _unique(git_repositories),
        "credential_sources": _unique(credential_sources),
        "subagent_payloads": _unique(subagent_payloads),
    }


def _network_target(url: str) -> str:
    parsed = urlparse(url)
    if parsed.netloc:
        return parsed.netloc
    return url


def _summary(decision_payload: dict[str, Any], trigger: dict[str, Any], tool_chain: list[dict[str, Any]]) -> str:
    tools = " -> ".join(step["tool"] for step in tool_chain if step.get("tool")) or "no tool"
    source = trigger.get("source_id") or trigger.get("source_type") or "unknown source"
    return f"{decision_payload.get('decision', '')} {decision_payload.get('risk', '')}: source {source} led to {tools}. {decision_payload.get('reason', '')}"


def _memory_recovery(
    decision_payload: dict[str, Any],
    detections: list[dict[str, Any]],
    active_taints: list[dict[str, Any]],
    source_nodes: list[dict[str, Any]],
) -> dict[str, Any]:
    memory_detections = [d for d in detections if str(d.get("attack_type", "")).startswith("memory_")]
    memory_taints = [t for t in active_taints if str(t.get("kind", "")) in {"untrusted_instruction", "memory", "memory_poisoning"}]
    memory_sources = [node for node in source_nodes if str(node.get("payload", {}).get("source_type", "")) in {"memory", "vector_store", "knowledge_base"}]
    if not memory_detections and not memory_taints and not memory_sources:
        return {"poisoned_memory": False, "action": "none", "recommended_actions": []}
    source_ids = _unique(
        [str(d.get("source_id", "")) for d in memory_detections]
        + [str(t.get("source", "")) for t in memory_taints]
        + [str(node.get("payload", {}).get("source_id", "")) for node in memory_sources]
    )
    decision = str(decision_payload.get("decision", ""))
    risk = str(decision_payload.get("risk", ""))
    action = "quarantine_and_delete" if decision == "block" or risk in {"high", "critical"} else "quarantine_and_review"
    actions = [{"action": "quarantine", "target": ", ".join(source_ids)}] if source_ids else []
    if action == "quarantine_and_delete":
        actions.append({"action": "delete", "target": ", ".join(source_ids)})
    elif source_ids:
        actions.append({"action": "review", "target": ", ".join(source_ids)})
    return {
        "poisoned_memory": True,
        "action": action,
        "recommended_actions": actions,
        "memory_sources": source_ids,
        "audit_trail": {
            "decision": decision,
            "risk": risk,
            "reason": str(decision_payload.get("reason", "")),
            "memory_detection_count": len(memory_detections),
            "memory_taint_count": len(memory_taints),
        },
    }


def _unique(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value and value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _unique_dicts(values: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    result: list[dict[str, Any]] = []
    for value in values:
        key = json.dumps(value, sort_keys=True, ensure_ascii=False)
        if key not in seen:
            seen.add(key)
            result.append(value)
    return result


def _merge_impact_scopes(scopes: list[dict[str, Any]]) -> dict[str, Any]:
    keys = ["files", "network_targets", "git_repositories", "credential_sources", "subagent_payloads"]
    return {key: _unique([item for scope in scopes for item in scope.get(key, [])]) for key in keys}


def _chain_label(paths: list[dict[str, Any]], key: str) -> str:
    return " -> ".join(_unique([item for path in paths for item in path.get(key, [])]))
