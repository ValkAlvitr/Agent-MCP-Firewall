from __future__ import annotations

from collections.abc import Callable, Mapping
from inspect import signature
from typing import Any

from langchain_core.callbacks import AsyncCallbackManagerForToolRun, CallbackManagerForToolRun
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import BaseTool
from langchain_core.tools.base import _get_runnable_config_param
from pydantic import Field

from traceguard.agent_sdk import AgentFrameworkGuard, AgentSDKContext


class TraceGuardLangChainTool(BaseTool):
    """A LangChain tool that enforces TraceGuard before delegating."""

    delegate: BaseTool = Field(exclude=True, repr=False)
    guard: AgentFrameworkGuard = Field(exclude=True, repr=False)
    context_provider: Callable[[], AgentSDKContext] = Field(exclude=True, repr=False)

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
            delegate=delegate,
            guard=guard,
            context_provider=context_provider,
        )
        return wrapped

    def _run(
        self,
        *args: Any,
        config: RunnableConfig,
        run_manager: CallbackManagerForToolRun | None = None,
        **kwargs: Any,
    ) -> Any:
        arguments = self._arguments(args, kwargs)
        self._evaluate(arguments)
        delegate_config = self._delegate_config(config, run_manager)
        if self.response_format == "content_and_artifact":
            # The outer BaseTool must receive the raw tuple before formatting it.
            raw_kwargs = self._raw_delegate_kwargs(self.delegate._run, kwargs, delegate_config, run_manager)
            return self.delegate._run(*args, **raw_kwargs)
        return self.delegate.invoke(arguments, config=delegate_config)

    async def _arun(
        self,
        *args: Any,
        config: RunnableConfig,
        run_manager: AsyncCallbackManagerForToolRun | None = None,
        **kwargs: Any,
    ) -> Any:
        arguments = self._arguments(args, kwargs)
        self._evaluate(arguments)
        delegate_config = self._delegate_config(config, run_manager)
        if self.response_format == "content_and_artifact":
            # The outer BaseTool must receive the raw tuple before formatting it.
            raw_kwargs = self._raw_delegate_kwargs(self.delegate._arun, kwargs, delegate_config, run_manager)
            return await self.delegate._arun(*args, **raw_kwargs)
        return await self.delegate.ainvoke(arguments, config=delegate_config)

    def _evaluate(self, arguments: Mapping[str, Any]) -> None:
        context = self.context_provider()
        self.guard.evaluate(
            framework="langchain",
            tool_name=self.delegate.name,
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

    @staticmethod
    def _delegate_config(
        config: RunnableConfig,
        run_manager: CallbackManagerForToolRun | AsyncCallbackManagerForToolRun | None,
    ) -> RunnableConfig:
        delegate_config = config.copy()
        if run_manager is not None:
            # BaseTool extracts run_id from config before calling _run/_arun.
            delegate_config["run_id"] = run_manager.run_id
        return delegate_config

    @staticmethod
    def _raw_delegate_kwargs(
        executor: Callable[..., Any],
        arguments: Mapping[str, Any],
        config: RunnableConfig,
        run_manager: CallbackManagerForToolRun | AsyncCallbackManagerForToolRun | None,
    ) -> dict[str, Any]:
        kwargs = dict(arguments)
        if signature(executor).parameters.get("run_manager"):
            kwargs["run_manager"] = run_manager
        if config_param := _get_runnable_config_param(executor):
            kwargs[config_param] = config
        return kwargs
