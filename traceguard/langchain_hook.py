from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from langchain_core.runnables import RunnableConfig
from langchain_core.runnables.config import ensure_config
from langchain_core.tools import BaseTool
from pydantic import PrivateAttr

from traceguard.agent_sdk import AgentFrameworkGuard, AgentSDKContext


class TraceGuardLangChainTool(BaseTool):
    """A LangChain tool that enforces TraceGuard before delegating."""

    _delegate: BaseTool = PrivateAttr()
    _guard: AgentFrameworkGuard = PrivateAttr()
    _context_provider: Callable[[], AgentSDKContext] = PrivateAttr()

    @classmethod
    def wrap(
        cls,
        delegate: BaseTool,
        guard: AgentFrameworkGuard,
        context_provider: Callable[[], AgentSDKContext],
    ) -> TraceGuardLangChainTool:
        if not isinstance(delegate, BaseTool):
            raise TypeError("delegate must be a LangChain BaseTool")

        wrapped = cls(
            name=delegate.name,
            description=delegate.description,
            args_schema=delegate.args_schema,
            return_direct=delegate.return_direct,
            tags=list(delegate.tags) if delegate.tags is not None else None,
            metadata=dict(delegate.metadata) if delegate.metadata is not None else None,
            response_format=delegate.response_format,
            handle_tool_error=delegate.handle_tool_error,
            handle_validation_error=delegate.handle_validation_error,
        )
        wrapped._delegate = delegate
        wrapped._guard = guard
        wrapped._context_provider = context_provider
        return wrapped

    def _run(
        self,
        *args: Any,
        config: RunnableConfig | None = None,
        **kwargs: Any,
    ) -> Any:
        arguments = self._arguments(args, kwargs)
        self._evaluate(arguments)
        return self._delegate.invoke(arguments, config=ensure_config())

    async def _arun(
        self,
        *args: Any,
        config: RunnableConfig | None = None,
        **kwargs: Any,
    ) -> Any:
        arguments = self._arguments(args, kwargs)
        self._evaluate(arguments)
        return await self._delegate.ainvoke(arguments, config=ensure_config())

    def _evaluate(self, arguments: Mapping[str, Any]) -> None:
        context = self._context_provider()
        self._guard.evaluate(
            framework="langchain",
            tool_name=self._delegate.name,
            arguments=arguments,
            context=context,
        )

    def _arguments(self, args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> dict[str, Any]:
        arguments: dict[str, Any] = {}
        if args:
            field_names = tuple(self.get_input_schema().model_fields)
            arguments.update(zip(field_names, args))
        arguments.update(kwargs)
        return arguments
