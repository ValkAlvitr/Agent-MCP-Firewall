from __future__ import annotations

import unittest
from unittest.mock import patch
from typing import Any

from crewai.tools import BaseTool
from pydantic import BaseModel

from traceguard.agent_sdk import (
    AgentFrameworkGuard,
    AgentSDKContext,
    AgentSDKEnforcementResult,
    TraceGuardBlockedToolCall,
)
from traceguard.agent_hook import evaluate_agent_hook
from traceguard.crewai_hook import TraceGuardCrewAITool
from traceguard.correlation import TRACEGUARD_CORRELATION_ENV, TraceGuardCorrelationContext


class ReadArgs(BaseModel):
    path: str


class RecordingTool(BaseTool):
    name: str = "fs.read"
    description: str = "Read one local file."
    args_schema: type[BaseModel] = ReadArgs
    invocations: int = 0

    def _run(self, path: str) -> str:
        self.invocations += 1
        return f"read:{path}"


class RecordingGuard(AgentFrameworkGuard):
    def __init__(self, decision: str = "allow") -> None:
        self.decision = decision
        self.calls: list[dict[str, Any]] = []

    def evaluate(
        self,
        framework: str,
        tool_name: str,
        arguments: dict[str, Any],
        context: AgentSDKContext,
    ) -> AgentSDKEnforcementResult:
        self.calls.append(
            {"framework": framework, "tool_name": tool_name, "arguments": arguments, "context": context}
        )
        if self.decision != "allow":
            raise TraceGuardBlockedToolCall(
                framework=framework,
                decision=self.decision,
                risk="high",
                reason="denied for test",
                tool_name=tool_name,
                call_id=context.call_id,
            )
        return AgentSDKEnforcementResult(
            framework=framework,
            decision="allow",
            control_action="allow",
            risk="low",
            reason="allowed for test",
            trace_id="123e4567-e89b-12d3-a456-426614174000",
            trace_sha256="a" * 64,
            provenance_complete=True,
            raw={},
        )


class CapturingGuard(AgentFrameworkGuard):
    def __init__(self) -> None:
        super().__init__(evaluator=evaluate_agent_hook)
        self.result: AgentSDKEnforcementResult | None = None

    def evaluate(self, *args: Any, **kwargs: Any) -> AgentSDKEnforcementResult:
        self.result = super().evaluate(*args, **kwargs)
        return self.result


def _context() -> AgentSDKContext:
    return AgentSDKContext(
        user_intent="Read the local README.",
        agent_id="crewai-test-agent",
        run_id="crewai-test-run",
        call_id="crewai-test-call",
    )


class TraceGuardCrewAIToolTests(unittest.TestCase):
    def test_allow_delegates_once_after_crewai_guard_evaluation(self) -> None:
        delegate = RecordingTool()
        guard = RecordingGuard()
        wrapped = TraceGuardCrewAITool.wrap(delegate, guard, _context)

        self.assertEqual(wrapped.run(path="README.md"), "read:README.md")
        self.assertEqual(delegate.invocations, 1)
        self.assertEqual(guard.calls[0]["framework"], "crewai")
        self.assertEqual(guard.calls[0]["arguments"], {"path": "README.md"})
        self.assertEqual(wrapped.name, delegate.name)
        self.assertEqual(wrapped.description, delegate.description)
        self.assertIs(wrapped.args_schema, delegate.args_schema)
        self.assertTrue(guard.calls[0]["context"].framework_version)

    def test_blocked_decision_never_invokes_delegate(self) -> None:
        delegate = RecordingTool()
        wrapped = TraceGuardCrewAITool.wrap(delegate, RecordingGuard("block"), _context)

        with self.assertRaises(TraceGuardBlockedToolCall):
            wrapped.run(path=".env")

        self.assertEqual(delegate.invocations, 0)

    def test_ask_user_decision_never_invokes_delegate(self) -> None:
        delegate = RecordingTool()
        wrapped = TraceGuardCrewAITool.wrap(delegate, RecordingGuard("ask_user"), _context)

        with self.assertRaises(TraceGuardBlockedToolCall):
            wrapped.run(path=".env")

        self.assertEqual(delegate.invocations, 0)

    def test_bad_context_fails_closed_before_delegate(self) -> None:
        delegate = RecordingTool()
        wrapped = TraceGuardCrewAITool.wrap(delegate, RecordingGuard(), lambda: object())

        with self.assertRaises(TraceGuardBlockedToolCall):
            wrapped.run(path="README.md")

        self.assertEqual(delegate.invocations, 0)

    def test_tampered_child_correlation_fails_closed_before_delegate(self) -> None:
        delegate = RecordingTool()
        wrapped = TraceGuardCrewAITool.wrap(delegate, RecordingGuard(), _context)
        context = TraceGuardCorrelationContext.create(
            trace_id="123e4567-e89b-12d3-a456-426614174000",
            parent_run_id="parent-run",
            parent_call_id="parent-call",
            issued_at=1_700_000_000,
        )
        tampered = context.to_environment_value()[:-1] + "A"

        with patch.dict("os.environ", {TRACEGUARD_CORRELATION_ENV: tampered}, clear=False):
            with self.assertRaises(TraceGuardBlockedToolCall):
                wrapped.run(path="README.md")

        self.assertEqual(delegate.invocations, 0)

    def test_valid_child_correlation_reuses_parent_trace_and_records_link(self) -> None:
        delegate = RecordingTool()
        guard = CapturingGuard()
        wrapped = TraceGuardCrewAITool.wrap(delegate, guard, _context)
        parent = TraceGuardCorrelationContext.create(
            trace_id="123e4567-e89b-12d3-a456-426614174000",
            parent_run_id="parent-run",
            parent_call_id="parent-call",
        )

        with patch.dict("os.environ", {TRACEGUARD_CORRELATION_ENV: parent.to_environment_value()}, clear=False):
            self.assertEqual(wrapped.run(path="README.md"), "read:README.md")

        assert guard.result is not None
        self.assertEqual(guard.result.trace_id, parent.trace_id)
        trace = guard.result.raw["trace"]
        nodes = [node for node in trace["nodes"] if node["type"] == "cross_process_correlation"]
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0]["payload"]["parent_run_id"], "parent-run")
        self.assertEqual(nodes[0]["payload"]["parent_call_id"], "parent-call")
        self.assertFalse(any("TRACEGUARD_CORRELATION_CONTEXT" in str(node) for node in trace["nodes"]))
        self.assertTrue(any(edge["type"] == "cross_process_correlation" for edge in trace["edges"]))
