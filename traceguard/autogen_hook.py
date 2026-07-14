from __future__ import annotations

from collections.abc import Callable, Mapping
from contextvars import ContextVar
from dataclasses import replace
from typing import Any

from autogen_core import CancellationToken
from autogen_core.tools import BaseTool
from pydantic import BaseModel

from traceguard.agent_sdk import AgentFrameworkGuard, AgentSDKContext


class TraceGuardAutoGenTool(BaseTool[BaseModel, Any]):
    """An AutoGen tool that enforces TraceGuard before delegated execution."""

    _COMPATIBILITY_ATTRIBUTES = ("_args_type", "_return_type", "_name", "_description", "_strict")

    def __init__(
        self,
        delegate: BaseTool[Any, Any],
        guard: AgentFrameworkGuard,
        context_provider: Callable[[], AgentSDKContext],
    ) -> None:
        compatibility = self._autogen_compatibility(delegate)
        super().__init__(
            args_type=compatibility["_args_type"],
            return_type=compatibility["_return_type"],
            name=compatibility["_name"],
            description=compatibility["_description"],
            strict=compatibility["_strict"],
        )
        self.delegate = delegate
        self.guard = guard
        self.context_provider = context_provider
        self._invocation_call_id: ContextVar[str | None] = ContextVar(
            f"traceguard_autogen_call_id_{id(self)}",
            default=None,
        )

    @classmethod
    def wrap(
        cls,
        delegate: BaseTool[Any, Any],
        guard: AgentFrameworkGuard,
        context_provider: Callable[[], AgentSDKContext],
    ) -> TraceGuardAutoGenTool:
        return cls(delegate, guard, context_provider)

    async def run(self, args: BaseModel, cancellation_token: CancellationToken) -> Any:
        arguments = args.model_dump(mode="json")
        context = self.context_provider()
        call_id = self._invocation_call_id.get()
        context = replace(context, call_id=call_id or context.call_id)
        self.guard.evaluate(
            framework="autogen",
            tool_name=self.delegate.name,
            arguments=arguments,
            context=context,
        )
        return await self.delegate.run(args, cancellation_token)

    async def run_json(
        self,
        args: Mapping[str, Any],
        cancellation_token: CancellationToken,
        call_id: str | None = None,
    ) -> Any:
        token = self._invocation_call_id.set(call_id)
        try:
            return await super().run_json(args, cancellation_token, call_id)
        finally:
            self._invocation_call_id.reset(token)

    @classmethod
    def _autogen_compatibility(cls, delegate: BaseTool[Any, Any]) -> dict[str, Any]:
        if not isinstance(delegate, BaseTool):
            raise TypeError("delegate must be an AutoGen BaseTool")
        missing = [name for name in cls._COMPATIBILITY_ATTRIBUTES if not hasattr(delegate, name)]
        if missing:
            attributes = ", ".join(missing)
            raise RuntimeError(
                "AutoGen 0.7.x BaseTool compatibility check failed: "
                f"delegate is missing required attribute(s): {attributes}."
            )
        return {name: getattr(delegate, name) for name in cls._COMPATIBILITY_ATTRIBUTES}
