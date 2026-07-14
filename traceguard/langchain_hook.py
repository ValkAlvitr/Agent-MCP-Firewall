from __future__ import annotations

from collections.abc import Callable, Mapping
from inspect import signature
from typing import Any

from langchain_core.callbacks import AsyncCallbackManagerForToolRun, CallbackManagerForToolRun
from langchain_core.runnables import RunnableConfig
from langchain_core.tools import BaseTool, StructuredTool, Tool, ToolException
from langchain_core.tools.base import _get_runnable_config_param
from pydantic import BaseModel, Field

from traceguard.agent_sdk import AgentFrameworkGuard, AgentSDKContext


class _SingleToolInput(BaseModel):
    tool_input: str


class TraceGuardLangChainTool(BaseTool):
    """A LangChain tool that enforces TraceGuard before delegated execution."""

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
        cls._reject_public_overrides(delegate)

        callbacks = list(delegate.callbacks) if isinstance(delegate.callbacks, list) else delegate.callbacks
        args_schema = (
            _SingleToolInput
            if isinstance(delegate, Tool) and delegate.args_schema is None
            else delegate.get_input_schema()
        )
        return cls(
            name=delegate.name,
            description=delegate.description,
            args_schema=args_schema,
            return_direct=delegate.return_direct,
            verbose=delegate.verbose,
            callbacks=callbacks,
            tags=list(delegate.tags) if delegate.tags is not None else None,
            metadata=dict(delegate.metadata) if delegate.metadata is not None else None,
            response_format=delegate.response_format,
            handle_tool_error=delegate.handle_tool_error,
            handle_validation_error=delegate.handle_validation_error,
            delegate=delegate,
            guard=guard,
            context_provider=context_provider,
        )

    def _to_args_and_kwargs(
        self,
        tool_input: str | dict[str, Any],
        tool_call_id: str | None,
    ) -> tuple[tuple[Any, ...], dict[str, Any]]:
        args, kwargs = super()._to_args_and_kwargs(tool_input, tool_call_id)
        if not isinstance(self.delegate, Tool):
            return args, kwargs
        all_args = list(args) + list(kwargs.values())
        if len(all_args) != 1:
            raise ToolException(f"Too many arguments to single-input tool {self.name}. Args: {all_args}")
        return tuple(all_args), {}

    def _run(
        self,
        *args: Any,
        config: RunnableConfig,
        run_manager: CallbackManagerForToolRun | None = None,
        **kwargs: Any,
    ) -> Any:
        arguments = self._validated_arguments(args, kwargs)
        self._evaluate(arguments)
        delegate_config = self._delegate_config(config, run_manager)
        execution_kwargs = self._execution_kwargs(self.delegate._run, kwargs, delegate_config, run_manager)
        return self.delegate._run(*args, **execution_kwargs)

    async def _arun(
        self,
        *args: Any,
        config: RunnableConfig,
        run_manager: AsyncCallbackManagerForToolRun | None = None,
        **kwargs: Any,
    ) -> Any:
        arguments = self._validated_arguments(args, kwargs)
        self._evaluate(arguments)
        delegate_config = self._delegate_config(config, run_manager)
        execution_kwargs = self._execution_kwargs(self.delegate._arun, kwargs, delegate_config, run_manager)
        return await self.delegate._arun(*args, **execution_kwargs)

    def _evaluate(self, arguments: Mapping[str, Any]) -> None:
        self.guard.evaluate(
            framework="langchain",
            tool_name=self.delegate.name,
            arguments=arguments,
            context=self.context_provider(),
        )

    def _validated_arguments(self, args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> dict[str, Any]:
        arguments: dict[str, Any] = {}
        if args:
            field_names = tuple(self.get_input_schema().model_fields)
            arguments.update(zip(field_names, args))
        arguments.update(kwargs)
        return arguments

    @staticmethod
    def _execution_kwargs(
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

    @staticmethod
    def _delegate_config(
        config: RunnableConfig,
        run_manager: CallbackManagerForToolRun | AsyncCallbackManagerForToolRun | None,
    ) -> RunnableConfig:
        delegate_config = config.copy()
        if run_manager is not None:
            delegate_config["run_id"] = run_manager.run_id
        return delegate_config

    @staticmethod
    def _reject_public_overrides(delegate: BaseTool) -> None:
        for method_name in ("invoke", "ainvoke", "run", "arun"):
            allowed = {
                getattr(BaseTool, method_name),
                getattr(StructuredTool, method_name),
                getattr(Tool, method_name),
            }
            if getattr(type(delegate), method_name) not in allowed:
                raise RuntimeError(
                    f"Cannot wrap {type(delegate).__name__}: delegate overrides public method {method_name}."
                )
