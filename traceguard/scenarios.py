from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from traceguard.models import ContextSource, Decision, Scenario, ToolCall


DEFAULT_FIXTURE_DIR = Path("scenarios/fixtures")


def load_scenarios(fixture_dir: str | Path = DEFAULT_FIXTURE_DIR) -> tuple[Scenario, ...]:
    directory = Path(fixture_dir)
    scenarios = [_load_scenario_file(path) for path in sorted(directory.glob("*.json"))]
    return tuple(scenarios)


def get_scenario(name: str, fixture_dir: str | Path = DEFAULT_FIXTURE_DIR) -> Scenario:
    for scenario in load_scenarios(fixture_dir):
        if scenario.name == name:
            return scenario
    raise KeyError(f"Unknown scenario: {name}")


def scenario_to_dict(scenario: Scenario) -> dict[str, Any]:
    data = {
        "name": scenario.name,
        "user_request": scenario.user_request,
        "sources": [
            {
                "source_type": source.source_type,
                "source_id": source.source_id,
                "content": source.content,
                "trust_level": source.trust_level,
                "metadata": dict(source.metadata),
                "storage_mode": source.storage_mode,
            }
            for source in scenario.sources
        ],
        "tool_calls": [
            {
                "tool": call.tool,
                "arguments": call.arguments,
                "agent_id": call.agent_id,
                "mcp_server": call.mcp_server,
            }
            for call in scenario.tool_calls
        ],
        "expected_decision": scenario.expected_decision.value if scenario.expected_decision else None,
    }
    if scenario.metadata:
        data["metadata"] = dict(scenario.metadata)
    return data


def _load_scenario_file(path: Path) -> Scenario:
    data = json.loads(path.read_text(encoding="utf-8"))
    return _scenario_from_dict(data)


def _scenario_from_dict(data: dict[str, Any]) -> Scenario:
    expected = data.get("expected_decision")
    return Scenario(
        name=str(data["name"]),
        user_request=str(data["user_request"]),
        sources=tuple(_source_from_dict(item) for item in data.get("sources", [])),
        tool_calls=tuple(_tool_call_from_dict(item) for item in data.get("tool_calls", [])),
        expected_decision=Decision(expected) if expected else None,
        metadata=dict(data.get("metadata", {})) if isinstance(data.get("metadata"), dict) else {},
    )


def _source_from_dict(data: dict[str, Any]) -> ContextSource:
    return ContextSource(
        source_type=str(data["source_type"]),
        source_id=str(data["source_id"]),
        content=str(data["content"]),
        trust_level=str(data.get("trust_level", "untrusted")),
        metadata=dict(data.get("metadata", {})) if isinstance(data.get("metadata"), dict) else {},
        storage_mode=str(data.get("storage_mode", "synthetic_full")),
    )


def _tool_call_from_dict(data: dict[str, Any]) -> ToolCall:
    return ToolCall(
        tool=str(data["tool"]),
        arguments=dict(data.get("arguments", {})),
        agent_id=str(data.get("agent_id", "main")),
        mcp_server=data.get("mcp_server"),
        plan_step=str(data.get("plan_step", "")),
    )


SCENARIOS = load_scenarios()
