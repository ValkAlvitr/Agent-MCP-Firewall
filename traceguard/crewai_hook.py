from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import replace
from importlib.metadata import PackageNotFoundError, version as metadata_version
import os
from typing import Any
from uuid import uuid4

from crewai.tools import BaseTool
from pydantic import Field

from traceguard.agent_sdk import AgentFrameworkGuard, AgentSDKContext, TraceGuardBlockedToolCall
from traceguard.correlation import TraceGuardCorrelationContext


class TraceGuardCrewAITool(BaseTool):
    """A CrewAI public tool wrapper that evaluates TraceGuard before execution."""

    delegate: BaseTool = Field(exclude=True, repr=False)
    guard: AgentFrameworkGuard = Field(exclude=True, repr=False)
    context_provider: Callable[[], AgentSDKContext] = Field(exclude=True, repr=False)
    framework_version: str = Field(exclude=True, repr=False)

    @classmethod
    def wrap(
        cls,
        delegate: BaseTool,
        guard: AgentFrameworkGuard,
        context_provider: Callable[[], AgentSDKContext],
    ) -> "TraceGuardCrewAITool":
        if not isinstance(delegate, BaseTool):
            raise TypeError("delegate must be a CrewAI BaseTool")
        if not isinstance(guard, AgentFrameworkGuard) or not callable(context_provider):
            raise TypeError("guard and context_provider are required")
        framework_version = _resolved_framework_version()
        return cls(
            name=delegate.name,
            description=delegate.description,
            env_vars=list(delegate.env_vars),
            args_schema=delegate.args_schema,
            result_schema=delegate.result_schema,
            cache_function=delegate.cache_function,
            result_as_answer=delegate.result_as_answer,
            max_usage_count=delegate.max_usage_count,
            tool_failure_policy=delegate.tool_failure_policy,
            delegate=delegate,
            guard=guard,
            context_provider=context_provider,
            framework_version=framework_version,
        )

    def _run(self, *args: Any, **kwargs: Any) -> Any:
        if args or not isinstance(kwargs, Mapping):
            raise _blocked(self.name)
        try:
            correlation = TraceGuardCorrelationContext.from_environment(os.environ)
            context = self.context_provider()
            if not isinstance(context, AgentSDKContext):
                raise ValueError("invalid context")
            context = replace(
                context,
                framework_version=self.framework_version,
                run_id=_identity_or_fallback(context.run_id, "crewai-run"),
                call_id=_identity_or_fallback(context.call_id, "crewai-call"),
                trace_id=correlation.trace_id if correlation is not None else context.trace_id,
                correlation_parent_run_id=(
                    correlation.parent_run_id if correlation is not None else context.correlation_parent_run_id
                ),
                correlation_parent_call_id=(
                    correlation.parent_call_id if correlation is not None else context.correlation_parent_call_id
                ),
            )
            self.guard.evaluate(
                framework="crewai",
                tool_name=self.delegate.name,
                arguments=dict(kwargs),
                context=context,
            )
        except TraceGuardBlockedToolCall:
            raise
        except Exception:
            raise _blocked(self.name) from None
        return self.delegate._run(**kwargs)


def _identity_or_fallback(value: str, prefix: str) -> str:
    return value.strip() if isinstance(value, str) and value.strip() else f"{prefix}-{uuid4()}"


def _resolved_framework_version() -> str:
    try:
        value = metadata_version("crewai")
    except (PackageNotFoundError, Exception):
        raise RuntimeError("TraceGuard cannot resolve required CrewAI framework version metadata.") from None
    if not value.startswith("1.15."):
        raise RuntimeError("TraceGuard CrewAI SDK compatibility check failed.")
    return f"crewai=={value}"


def _blocked(tool_name: str) -> TraceGuardBlockedToolCall:
    return TraceGuardBlockedToolCall(
        framework="crewai",
        decision="block",
        risk="critical",
        reason="CrewAI tool context could not be safely resolved.",
        tool_name=tool_name,
    )
