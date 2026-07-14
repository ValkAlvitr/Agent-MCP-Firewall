from __future__ import annotations

from collections.abc import Callable, Mapping
from inspect import Parameter, signature
from typing import Annotated, Any

from langchain_core.callbacks import AsyncCallbackManagerForToolRun, CallbackManagerForToolRun
from langchain_core.runnables import RunnableConfig
from langchain_core.runnables.config import patch_config
from langchain_core.tools import BaseTool, StructuredTool, Tool, ToolException
from langchain_core.tools.base import _get_runnable_config_param
from pydantic import ConfigDict, Field, PlainSerializer, SkipValidation, create_model

from traceguard.agent_sdk import AgentFrameworkGuard, AgentSDKContext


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
        if delegate.args_schema is not None:
            args_schema = delegate.get_input_schema()
        elif isinstance(delegate, Tool):
            args_schema = cls._tool_input_schema(delegate)
        else:
            args_schema = cls._base_tool_input_schema(delegate)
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
            extras=dict(delegate.extras) if delegate.extras is not None else None,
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
            raise self._tool_arity_error(all_args)
        return tuple(all_args), {}

    def _parse_input(
        self,
        tool_input: str | dict[str, Any],
        tool_call_id: str | None,
    ) -> str | dict[str, Any]:
        if isinstance(self.delegate, Tool) and isinstance(tool_input, dict):
            raw_arguments = tool_input.get("args") if tool_input.get("type") == "tool_call" else tool_input
            arguments = dict(raw_arguments) if isinstance(raw_arguments, Mapping) else {}
            if len(arguments) != 1:
                raise self._tool_arity_error(list(arguments.values()))
            tool_input = arguments
        return super()._parse_input(tool_input, tool_call_id)

    def _tool_arity_error(self, arguments: list[Any]) -> ToolException:
        return ToolException(
            f"Too many arguments to single-input tool {self.name}.\n"
            f"                Consider using StructuredTool instead. Args: {arguments}"
        )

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
        signature_source = (
            self.delegate._run
            if self.delegate.__class__._arun is BaseTool._arun
            else self.delegate._arun
        )
        execution_kwargs = self._execution_kwargs(signature_source, kwargs, delegate_config, run_manager)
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
        if run_manager is None:
            return config.copy()
        return patch_config(config, callbacks=run_manager.get_child())

    @staticmethod
    def _reject_public_overrides(delegate: BaseTool) -> None:
        for method_name in ("invoke", "ainvoke", "run", "arun"):
            if method_name in delegate.__dict__:
                raise RuntimeError(
                    f"Cannot wrap {type(delegate).__name__}: instance overrides public method {method_name}."
                )
            allowed = {
                getattr(BaseTool, method_name),
                getattr(StructuredTool, method_name),
                getattr(Tool, method_name),
            }
            if getattr(type(delegate), method_name) not in allowed:
                raise RuntimeError(
                    f"Cannot wrap {type(delegate).__name__}: delegate overrides public method {method_name}."
                )

    @staticmethod
    def _base_tool_input_schema(delegate: BaseTool) -> type[Any]:
        config_param = _get_runnable_config_param(delegate._run)
        fields: dict[str, tuple[Any, Any]] = {}
        for parameter in signature(delegate._run).parameters.values():
            if parameter.name in {config_param, "run_manager"}:
                continue
            if parameter.kind in {Parameter.VAR_POSITIONAL, Parameter.VAR_KEYWORD}:
                continue
            annotation = Any if parameter.annotation is Parameter.empty else parameter.annotation
            default = ... if parameter.default is Parameter.empty else parameter.default
            fields[parameter.name] = (
                Annotated[
                    SkipValidation[annotation],
                    PlainSerializer(lambda value: value, return_type=Any),
                ],
                default,
            )
        return create_model(
            f"{delegate.name}Input",
            __config__=ConfigDict(extra="allow"),
            **fields,
        )

    @staticmethod
    def _tool_input_schema(delegate: Tool) -> type[Any]:
        fields: list[tuple[str, Any]] = []
        for executor in (delegate.func, delegate.coroutine):
            if executor is None:
                continue
            parameters = signature(executor).parameters
            config_param = _get_runnable_config_param(executor)
            public_parameters = [
                parameter
                for parameter in parameters.values()
                if parameter.name not in {config_param, "callbacks"}
            ]
            if len(public_parameters) != 1:
                raise RuntimeError("A schema-less LangChain Tool must have exactly one public input.")
            parameter = public_parameters[0]
            if parameter.kind not in {Parameter.POSITIONAL_ONLY, Parameter.POSITIONAL_OR_KEYWORD}:
                raise RuntimeError("A schema-less LangChain Tool must have exactly one public input.")
            default = ... if parameter.default is Parameter.empty else parameter.default
            fields.append((parameter.name, default))

        if not fields or any(field != fields[0] for field in fields[1:]):
            raise RuntimeError("A schema-less LangChain Tool must have exactly one consistent public input.")
        name, _default = fields[0]
        return create_model(
            f"{delegate.name}Input",
            __config__=ConfigDict(extra="allow"),
            **{name: (Any, ...)},
        )
