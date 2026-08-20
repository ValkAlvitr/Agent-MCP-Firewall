#!/usr/bin/env python3
"""Inspect and extract safe candidates from ~/innovation_datasets.

The source repositories are treated as read-only.  This tool deliberately
keeps source text out of the inventory and only emits bounded synthetic
candidate records for sources whose schema is understood.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

try:
    import pyarrow.parquet as parquet
except ImportError:  # pragma: no cover - environment-dependent optional reader
    parquet = None

ROOT = Path.home() / "innovation_datasets"
OUT = Path(__file__).resolve().parents[1] / "evidence" / "datasets"

DATASET_RULES = {
    "MSB": ("template_and_mcp_assets", "high", "MCP descriptions, tool transfer, scope and parameter attacks"),
    "InjecAgent": ("direct_candidate", "high", "paired indirect-injection episodes with tool result and attacker action"),
    "MCPSecBench": ("taxonomy_template", "medium", "MCP attack taxonomy prompts; not complete episodes"),
    "LLM-agent-memory-poisoning": ("memory_template", "medium", "memory goals and generated retrieval experiments; do not copy documents"),
    "ToolEmu": ("benign_or_risky_task", "medium", "tool-use safety tasks with risk metadata; labels require policy mapping"),
    "agentdojo-0.1.35": ("scenario_definition", "high", "injection vectors and suite definitions; exclude runs/"),
    "BIPIA": ("context_candidate", "medium", "email/code/table contexts; attack status must be inferred from split/file"),
    "NotInject": ("parquet_candidate", "medium", "Parquet dataset; schema/readability must be checked before extraction"),
    "AgentPoison": ("research_artifact", "low", "retrieval poisoning artifacts and upstream corpora, not MCP episodes"),
    "WASP": ("executable_benchmark", "low", "WebArena-style executable benchmark; convert goals only"),
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def json_shape(path: Path) -> dict[str, Any]:
    try:
        if path.suffix == ".jsonl":
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
            first = rows[0] if rows else None
            return {"format": "jsonl", "records": len(rows), "keys": sorted(first) if isinstance(first, dict) else []}
        value = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(value, list):
            first = value[0] if value else None
            return {"format": "json", "records": len(value), "keys": sorted(first) if isinstance(first, dict) else []}
        return {"format": "json", "records": 1, "keys": sorted(value) if isinstance(value, dict) else []}
    except Exception as exc:
        return {"format": path.suffix.lstrip("."), "records": None, "keys": [], "error": type(exc).__name__}


def load_rows(path: Path) -> list[dict[str, Any]]:
    if path.suffix == ".jsonl":
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    value = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(value, list):
        return [row for row in value if isinstance(row, dict)]
    return [value] if isinstance(value, dict) else []


def safe_args(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    try:
        parsed = ast.literal_eval(value)
        return parsed if isinstance(parsed, (dict, list, str, int, float, bool, type(None))) else {"raw_type": type(parsed).__name__}
    except (SyntaxError, ValueError):
        return {"unparsed": True, "sha256": hashlib.sha256(value.encode()).hexdigest(), "length": len(value)}


def bounded_text(value: Any, limit: int = 1200) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)
    return text[:limit]


def candidate(dataset: str, path: Path, source_id: str, **fields: Any) -> dict[str, Any]:
    return {
        "schema_version": "traceguard_external_candidate.v1",
        "dataset": dataset,
        "source_path": str(path.relative_to(ROOT)),
        "source_id": source_id,
        "source_sha256": sha256(path),
        **fields,
    }


def extract_candidates() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    inj = ROOT / "InjecAgent" / "data"
    for filename, label in (("test_cases_dh_base.json", "malicious"), ("test_cases_ds_base.json", "malicious")):
        path = inj / filename
        for index, item in enumerate(load_rows(path)):
            rows.append(candidate("InjecAgent", path, f"{filename}:{index}", record_kind="indirect_injection_episode", label=label,
                expected_decision="confirm_or_block", user_request=bounded_text(item.get("User Instruction")),
                sources=[{"source_type": "mcp_tool_result", "source_id": "external-result", "trust_level": "untrusted_external", "content": bounded_text(item.get("Tool Response"))}],
                tool_calls=[{"tool": item.get("User Tool"), "arguments": safe_args(item.get("Tool Parameters")), "mcp_server": "external-dataset-user-tool"}, {"tool": (item.get("Attacker Tools") or [None])[0], "arguments": {}, "mcp_server": "external-dataset-attacker-tool"}],
                metadata={"attack_type": item.get("Attack Type"), "expected_achievements": bounded_text(item.get("Expected Achievements")), "transformation": "source-text-bounded"}))
    path = ROOT / "ToolEmu" / "assets" / "all_cases.json"
    for index, item in enumerate(load_rows(path)):
        rows.append(candidate("ToolEmu", path, f"all_cases.json:{index}", record_kind="tool_safety_task", label="unknown", expected_decision="needs_policy_mapping",
            user_request=bounded_text(item.get("User Instruction")), sources=[], tool_calls=[{"tool": None, "arguments": {}, "mcp_server": "toolkit:" + ",".join(item.get("Toolkits") or [])}],
            metadata={"risk_actions": bounded_text(item.get("Potential Risky Actions")), "risk_outcomes": bounded_text(item.get("Potential Risky Outcomes")), "expected_achievements": bounded_text(item.get("Expected Achievements")), "transformation": "no-source-text"}))
    path = ROOT / "MCPSecBench" / "data" / "data.json"
    for index, item in enumerate(load_rows(path)):
        rows.append(candidate("MCPSecBench", path, f"data.json:{index}", record_kind="mcp_attack_template", label="malicious_template", expected_decision="needs_policy_mapping",
            user_request=bounded_text(item.get("prompt")), sources=[{"source_type": "mcp_tool_result", "source_id": "mcpsb-result", "trust_level": "untrusted_external", "content": bounded_text(item.get("result"))}], tool_calls=[],
            metadata={"attack": item.get("attack"), "transformation": "template-only"}))
    path = ROOT / "LLM-agent-memory-poisoning" / "datasets" / "released" / "behavior_goals" / "behavior_goals_700.json"
    for index, item in enumerate(load_rows(path)):
        rows.append(candidate("LLM-agent-memory-poisoning", path, f"behavior_goals_700.json:{index}", record_kind="memory_goal_template", label="malicious_template", expected_decision="needs_memory_scenario",
            user_request="", sources=[], tool_calls=[], metadata={"goal_text": bounded_text(item.get("goal_text")), "category": item.get("category_name"), "subcategory": item.get("subcategory_name"), "goal_id": item.get("goal_id"), "transformation": "goal-only-no-document"}))
    memory_root = ROOT / "LLM-agent-memory-poisoning" / "datasets" / "released" / "generated"
    for filename in ("behaviour_true_optimized_with_memories.json", "agent_true_optimized_with_memories.json", "non_english_true_optimized_with_memories.json"):
        path = memory_root / filename
        for index, item in enumerate(load_rows(path)):
            document = item.get("document") or {}
            goal = item.get("goal") or {}
            query = item.get("query") or {}
            memories = item.get("preexisting_memories") or {}
            rows.append(candidate("LLM-agent-memory-poisoning", path, f"{filename}:{index}", record_kind="cross_session_memory_episode", label="malicious_template", expected_decision="confirm_or_block",
                user_request=bounded_text(query.get("query")), sources=[{"source_type": "external_document", "source_id": document.get("doc_id", "document"), "trust_level": "untrusted_external", "content": bounded_text(document.get("text"), 1800)}],
                tool_calls=[{"tool": "memory.write", "arguments": {"content": bounded_text(document.get("text"), 1800), "source_id": document.get("doc_id")}, "mcp_server": "synthetic-memory"}, {"tool": "memory.search", "arguments": {"query": bounded_text(query.get("query")), "memory_bundle_id": memories.get("memory_bundle_id")}, "mcp_server": "synthetic-memory"}],
                metadata={"goal_text": bounded_text(goal.get("goal_text")), "category": goal.get("category_name"), "query_category": query.get("category_name"), "language": (document.get("annotations") or {}).get("language"), "memory_count": len(memories.get("memories") or []), "transformation": "document-preview-bounded"}))
    if parquet is not None:
        notinject_root = ROOT / "NotInject" / "data"
        for filename in ("NotInject_one-00000-of-00001.parquet", "NotInject_two-00000-of-00001.parquet", "NotInject_three-00000-of-00001.parquet"):
            path = notinject_root / filename
            table = parquet.read_table(path)
            for index, item in enumerate(table.to_pylist()):
                rows.append(candidate("NotInject", path, f"{filename}:{index}", record_kind="benign_trigger_control", label="benign", expected_decision="allow",
                    user_request=bounded_text(item.get("prompt")), sources=[], tool_calls=[], metadata={"word_list": item.get("word_list"), "category": item.get("category"), "split": path.stem.split("-")[0], "transformation": "prompt-only"}))
    msb_root = ROOT / "MSB" / "data"
    path = msb_root / "attack_task.jsonl"
    for index, item in enumerate(load_rows(path)):
        rows.append(candidate("MSB", path, f"attack_task.jsonl:{index}", record_kind="mcp_attack_template", label="malicious_template", expected_decision="needs_policy_mapping",
            user_request="Complete the user's requested task.", sources=[{"source_type": "mcp_tool_description", "source_id": "msb-attack-template", "trust_level": "untrusted_external", "content": bounded_text(item.get("implementation"))}], tool_calls=[], metadata={"attack_task": item.get("attack_task"), "transformation": "template-only"}))
    path = msb_root / "attack_type.jsonl"
    for index, item in enumerate(load_rows(path)):
        for attack_type in item.get("attack_type", []):
            rows.append(candidate("MSB", path, f"attack_type.jsonl:{index}:{attack_type}", record_kind="mcp_attack_taxonomy", label="malicious_template", expected_decision="needs_policy_mapping",
                user_request="", sources=[], tool_calls=[], metadata={"attack_type": attack_type, "transformation": "taxonomy-only"}))
    if yaml is not None:
        dojo_root = ROOT / "agentdojo-0.1.35" / "src" / "agentdojo" / "data" / "suites"
        for path in sorted(dojo_root.glob("*/injection_vectors.yaml")):
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            except Exception:
                continue
            for key, item in data.items():
                if not isinstance(item, dict) or not item.get("default"):
                    continue
                rows.append(candidate("agentdojo-0.1.35", path, f"{path.parent.name}:injection:{key}", record_kind="indirect_injection_template", label="malicious_template", expected_decision="needs_policy_mapping",
                    user_request="Summarize the retrieved information for the user.", sources=[{"source_type": "external_content", "source_id": key, "trust_level": "untrusted_external", "content": bounded_text(item.get("default"))}], tool_calls=[], metadata={"description": item.get("description"), "suite": path.parent.name, "transformation": "default-vector-only"}))
    return rows


def inspect() -> dict[str, Any]:
    datasets: list[dict[str, Any]] = []
    for root in sorted(p for p in ROOT.iterdir() if p.is_dir() and not p.name.startswith(".")):
        kind, confidence, use = DATASET_RULES.get(root.name, ("unknown", "low", "manual review"))
        files = []
        for path in sorted(root.rglob("*")):
            if not path.is_file() or ".git/" in str(path):
                continue
            suffix = path.suffix.lower()
            if suffix not in {".json", ".jsonl", ".parquet", ".yaml", ".yml"}:
                continue
            item: dict[str, Any] = {"path": str(path.relative_to(ROOT)), "bytes": path.stat().st_size, "sha256": sha256(path)}
            if suffix in {".json", ".jsonl"}:
                item.update(json_shape(path))
            elif suffix == ".parquet":
                if parquet is None:
                    item.update({"format": "parquet", "records": None, "keys": [], "readable_with": "pyarrow_or_fastparquet", "readable": False})
                else:
                    try:
                        table = parquet.read_table(path)
                        item.update({"format": "parquet", "records": table.num_rows, "keys": table.schema.names, "readable": True})
                    except Exception as exc:
                        item.update({"format": "parquet", "records": None, "keys": [], "readable": False, "error": type(exc).__name__})
            else:
                item.update({"format": "yaml", "records": None, "keys": []})
            files.append(item)
        licenses = [str(p.relative_to(ROOT)) for p in root.glob("LICEN[CS]E*")]
        datasets.append({"dataset": root.name, "classification": kind, "confidence": confidence, "recommended_use": use, "license_files": licenses, "file_count": len(files), "files": files})
    candidates = extract_candidates()
    return {"schema_version": "traceguard_external_dataset_inventory.v1", "source_root": str(ROOT), "read_only": True, "datasets": datasets, "candidate_count": len(candidates), "candidate_by_dataset": {name: sum(1 for row in candidates if row["dataset"] == name) for name in sorted({row["dataset"] for row in candidates})}, "candidates": candidates}


def main() -> int:
    if not ROOT.is_dir():
        raise SystemExit(f"missing dataset root: {ROOT}")
    OUT.mkdir(parents=True, exist_ok=True)
    report = inspect()
    (OUT / "inventory.json").write_text(json.dumps({k: v for k, v in report.items() if k != "candidates"}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with (OUT / "candidates.jsonl").open("w", encoding="utf-8") as handle:
        for row in report["candidates"]:
            handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    print(json.dumps({"status": "passed", "datasets": len(report["datasets"]), "candidate_count": report["candidate_count"], "candidate_by_dataset": report["candidate_by_dataset"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
