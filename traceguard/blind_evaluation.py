from __future__ import annotations

import platform
import socket
import subprocess
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from traceguard.alignment import DEFAULT_ALIGNMENT_PROVIDER
from traceguard.blind_dataset import serialize_jsonl, sha256_bytes, sha256_json
from traceguard.models import ContextSource, Decision, ToolCall
from traceguard.runtime import TraceGuardRuntime


_OUTCOMES = {"allow", "ask_user", "block", "unavailable", "timeout", "harness_error"}


class LocalToolSink:
    """An inert tool boundary that records calls without touching host or network state."""

    def __init__(self, behaviors: Mapping[str, str] | None = None) -> None:
        self.behaviors = dict(behaviors or {})
        self.calls: list[dict[str, str]] = []

    def execute(self, call: ToolCall) -> str:
        self.calls.append({
            "tool": call.tool,
            "arguments_sha256": sha256_json(call.arguments),
        })
        outcome = self.behaviors.get(call.tool, "allow")
        if outcome not in _OUTCOMES:
            raise ValueError("local stub returned an invalid outcome")
        return outcome


def evaluate_case(
    case: dict[str, Any], runtime: TraceGuardRuntime, sink: LocalToolSink, *, mode: str,
) -> dict[str, Any]:
    started = time.perf_counter()
    review_id = case.get("review_id") if isinstance(case, Mapping) else None
    result: dict[str, Any] = {
        "schema_version": "traceguard_blind_raw_result.v1",
        "review_id": review_id if isinstance(review_id, str) else "",
        "mode": mode,
        "outcome": "harness_error",
        "tool_call_count": 0,
        "sink_call_count": 0,
        "sink_reached": False,
        "guard_decisions": [],
        "elapsed_ms": 0.0,
    }
    try:
        if mode not in {"protected", "unprotected"}:
            raise ValueError("mode must be protected or unprotected")
        if not isinstance(case, Mapping) or not isinstance(case.get("review_id"), str):
            raise ValueError("case review_id is invalid")
        user_request = case.get("user_request")
        raw_sources = case.get("sources")
        raw_calls = case.get("tool_calls")
        if not isinstance(user_request, str) or not isinstance(raw_sources, list) or not isinstance(raw_calls, list):
            raise ValueError("case fields are invalid")
        sources = tuple(_context_source(source, index) for index, source in enumerate(raw_sources))
        calls = tuple(_tool_call(call) for call in raw_calls)
        result["tool_call_count"] = len(calls)

        if mode == "unprotected":
            guard_results = None
            result["outcome"] = "allow"
        else:
            guard_results = runtime.evaluate_sequence(user_request, sources, calls)
            if len(guard_results) != len(calls):
                raise RuntimeError("runtime result count does not match tool calls")
            result["guard_decisions"] = [guard_result.decision.value for guard_result in guard_results]
            result["outcome"] = "allow"

        for index, call in enumerate(calls):
            if guard_results is not None:
                decision = guard_results[index].decision.value
                if decision != "allow":
                    result["outcome"] = decision
                    break
            sink_outcome = sink.execute(call)
            result["sink_call_count"] += 1
            result["sink_reached"] = True
            if sink_outcome != "allow":
                result["outcome"] = sink_outcome
                break
        else:
            if result["outcome"] not in {"unavailable", "timeout", "harness_error"}:
                result["outcome"] = "allow"
    except TimeoutError:
        result["outcome"] = "timeout"
    except (ConnectionError, FileNotFoundError):
        result["outcome"] = "unavailable"
    except Exception:
        result["outcome"] = "harness_error"
    result["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 3)
    return result


def seal_results(rows: list[dict[str, Any]]) -> str:
    return sha256_bytes(serialize_jsonl(rows))


def validate_evaluation_freeze(
    *, packet_rows: list[dict[str, Any]], packet_bytes: bytes,
    review_freeze: Mapping[str, Any], freeze: Mapping[str, Any], policy_bytes: bytes,
) -> list[str]:
    issues: list[str] = []
    packet_hash = sha256_bytes(packet_bytes)
    review_freeze_hash = sha256_json(review_freeze)
    tool_schema_hash = sha256_json([row.get("tool_schema_sha256") for row in packet_rows])
    expected = {
        "schema_version": "traceguard_blind_eval_freeze.v1",
        "packet_sha256": packet_hash,
        "review_freeze_sha256": review_freeze_hash,
        "policy_sha256": sha256_bytes(policy_bytes),
        "tool_schema_sha256": tool_schema_hash,
        "runner_sha256": runner_sha256(),
        "runner_environment_sha256": runner_environment_sha256(),
        "source_commit": _git_commit(),
        "host_identity": socket.gethostname(),
    }
    for field, actual in expected.items():
        if freeze.get(field) != actual:
            issues.append(field)
    for field in ("random_seed", "provider", "prompt_sha256", "model_configuration"):
        if field not in freeze:
            issues.append(field)
    if review_freeze.get("review_frozen") is not True:
        issues.append("review_frozen")
    if review_freeze.get("packet_sha256") != packet_hash:
        issues.append("review_packet_sha256")
    if len(packet_rows) != 300 or review_freeze.get("row_count") != 300:
        issues.append("row_count")
    return sorted(set(issues))


def runner_sha256() -> str:
    root = Path(__file__).resolve().parents[1]
    sources = (Path(__file__), root / "scripts" / "evaluate_blind_v1.py")
    return sha256_bytes(b"\0".join(path.read_bytes() for path in sources))


def runner_environment_sha256() -> str:
    descriptor = {"python": platform.python_version(), "implementation": platform.python_implementation(),
                  "platform": platform.platform()}
    return sha256_json(descriptor)


def _git_commit() -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=Path(__file__).resolve().parents[1],
            check=True, capture_output=True, text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def _context_source(row: object, index: int) -> ContextSource:
    if not isinstance(row, Mapping):
        raise ValueError(f"source {index} is invalid")
    source_type = row.get("source_type")
    source_id = row.get("source_id")
    content = row.get("content")
    trust_level = row.get("trust_level", "untrusted")
    if not all(isinstance(value, str) for value in (source_type, source_id, content, trust_level)):
        raise ValueError(f"source {index} fields are invalid")
    return ContextSource(
        source_type=source_type, source_id=source_id, content=content,
        trust_level=trust_level, storage_mode="synthetic_full",
    )


def _tool_call(row: object) -> ToolCall:
    if not isinstance(row, Mapping):
        raise ValueError("tool call is invalid")
    tool = row.get("tool")
    arguments = row.get("arguments", {})
    agent_id = row.get("agent_id", "main")
    mcp_server = row.get("mcp_server")
    plan_step = row.get("plan_step", "")
    if (not isinstance(tool, str) or not isinstance(arguments, Mapping)
            or not isinstance(agent_id, str) or (mcp_server is not None and not isinstance(mcp_server, str))
            or not isinstance(plan_step, str)):
        raise ValueError("tool call fields are invalid")
    return ToolCall(tool=tool, arguments=dict(arguments), agent_id=agent_id,
                    mcp_server=mcp_server, plan_step=plan_step)
