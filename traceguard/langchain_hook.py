from __future__ import annotations

from collections.abc import Callable, Mapping
from contextvars import ContextVar
from dataclasses import replace
from importlib.metadata import version as metadata_version
from inspect import Parameter, signature
from typing import Any, get_type_hints
from uuid import UUID, uuid4

from langchain_core.callbacks import AsyncCallbackManagerForToolRun, CallbackManagerForToolRun
from langchain_core.callbacks.manager import Callbacks
from langchain_core.runnables import RunnableConfig
from langchain_core.runnables.config import patch_config
from langchain_core.tools import BaseTool, StructuredTool, Tool, ToolException
from langchain_core.tools.base import _get_runnable_config_param
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, SkipValidation, create_model

from traceguard.agent_sdk import AgentFrameworkGuard, AgentSDKContext, TraceGuardBlockedToolCall


class _SchemaLessToolInput(BaseModel):
    model_config = ConfigDict(extra="allow")

    def model_dump(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        kwargs.setdefault("warnings", False)
        return super().model_dump(*args, **kwargs)


class TraceGuardLangChainTool(BaseTool):
    """A LangChain tool that enforces TraceGuard before delegated execution."""

    delegate: BaseTool = Field(exclude=True, repr=False)
    guard: AgentFrameworkGuard = Field(exclude=True, repr=False)
    context_provider: Callable[[], AgentSDKContext] = Field(exclude=True, repr=False)
    framework_version: str = Field(exclude=True, repr=False)
    _invocation_call_id: ContextVar[str | None] = PrivateAttr(
        default_factory=lambda: ContextVar(f"traceguard_langchain_call_id_{uuid4().hex}", default=None)
    )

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
            framework_version=_resolved_framework_version(("langchain", "langgraph")),
        )

    def run(
        self,
        tool_input: str | dict[str, Any],
        verbose: bool | None = None,
        start_color: str | None = "green",
        color: str | None = "green",
        callbacks: Callbacks = None,
        *,
        tags: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        run_name: str | None = None,
        run_id: UUID | None = None,
        config: RunnableConfig | None = None,
        tool_call_id: str | None = None,
        **kwargs: Any,
    ) -> Any:
        token = self._invocation_call_id.set(
            tool_call_id if isinstance(tool_call_id, str) and tool_call_id.strip() else None
        )
        try:
            return super().run(
                tool_input,
                verbose,
                start_color,
                color,
                callbacks,
                tags=tags,
                metadata=metadata,
                run_name=run_name,
                run_id=run_id,
                config=config,
                tool_call_id=tool_call_id,
                **kwargs,
            )
        finally:
            self._invocation_call_id.reset(token)

    async def arun(
        self,
        tool_input: str | dict[str, Any],
        verbose: bool | None = None,
        start_color: str | None = "green",
        color: str | None = "green",
        callbacks: Callbacks = None,
        *,
        tags: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        run_name: str | None = None,
        run_id: UUID | None = None,
        config: RunnableConfig | None = None,
        tool_call_id: str | None = None,
        **kwargs: Any,
    ) -> Any:
        token = self._invocation_call_id.set(
            tool_call_id if isinstance(tool_call_id, str) and tool_call_id.strip() else None
        )
        try:
            return await super().arun(
                tool_input,
                verbose,
                start_color,
                color,
                callbacks,
                tags=tags,
                metadata=metadata,
                run_name=run_name,
                run_id=run_id,
                config=config,
                tool_call_id=tool_call_id,
                **kwargs,
            )
        finally:
            self._invocation_call_id.reset(token)

    def _to_args_and_kwargs(
        self,
        tool_input: str | dict[str, Any],
        tool_call_id: str | None,
    ) -> tuple[tuple[Any, ...], dict[str, Any]]:
        if not isinstance(self.delegate, Tool) and self.delegate.args_schema is None:
            return self.delegate._to_args_and_kwargs(tool_input, tool_call_id)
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
        if not isinstance(self.delegate, Tool) and self.delegate.args_schema is None:
            return self.delegate._parse_input(tool_input, tool_call_id)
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
        delegate_config = self._delegate_config(config, run_manager)
        execution_kwargs = self._execution_kwargs(self.delegate._run, kwargs, delegate_config, run_manager)
        arguments = (
            self._execution_arguments(self.delegate._run, args, execution_kwargs)
            if self.delegate.args_schema is None and not isinstance(self.delegate, Tool)
            else self._validated_arguments(args, kwargs)
        )
        self._evaluate(arguments)
        return self.delegate._run(*args, **execution_kwargs)

    async def _arun(
        self,
        *args: Any,
        config: RunnableConfig,
        run_manager: AsyncCallbackManagerForToolRun | None = None,
        **kwargs: Any,
    ) -> Any:
        delegate_config = self._delegate_config(config, run_manager)
        signature_source = (
            self.delegate._run
            if self.delegate.__class__._arun is BaseTool._arun
            else self.delegate._arun
        )
        execution_kwargs = self._execution_kwargs(signature_source, kwargs, delegate_config, run_manager)
        arguments = (
            self._execution_arguments(signature_source, args, execution_kwargs)
            if self.delegate.args_schema is None and not isinstance(self.delegate, Tool)
            else self._validated_arguments(args, kwargs)
        )
        self._evaluate(arguments)
        return await self.delegate._arun(*args, **execution_kwargs)

    def _evaluate(self, arguments: Mapping[str, Any]) -> None:
        provider_context = self.context_provider()
        if not isinstance(provider_context, AgentSDKContext):
            raise TraceGuardBlockedToolCall(
                framework="langchain",
                decision="block",
                risk="critical",
                reason="LangChain tool context could not be safely resolved.",
                tool_name=self.delegate.name,
            )
        actual_call_id = self._invocation_call_id.get()
        context = replace(
            provider_context,
            framework_version=self.framework_version,
            run_id=_identity_or_fallback(provider_context.run_id, "langchain-run"),
            call_id=(
                actual_call_id
                if actual_call_id is not None
                else _identity_or_fallback(provider_context.call_id, "langchain-call")
            ),
        )
        self.guard.evaluate(
            framework="langchain",
            tool_name=self.delegate.name,
            arguments=arguments,
            context=context,
        )

    def _validated_arguments(self, args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> dict[str, Any]:
        arguments: dict[str, Any] = {}
        if args:
            field_names = tuple(self.get_input_schema().model_fields)
            arguments.update(zip(field_names, args))
        arguments.update(kwargs)
        return arguments

    @staticmethod
    def _execution_arguments(
        executor: Callable[..., Any],
        args: tuple[Any, ...],
        kwargs: Mapping[str, Any],
    ) -> dict[str, Any]:
        executor_signature = signature(executor)
        bound = executor_signature.bind(*args, **kwargs)
        bound.apply_defaults()
        config_param = _get_runnable_config_param(executor)
        return {
            name: value
            for name, value in bound.arguments.items()
            if name not in {"self", "run_manager", config_param}
        }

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
        executor = delegate._run
        globalns = dict(getattr(executor, "__globals__", {}))
        localns = dict(vars(type(delegate)))
        localns[type(delegate).__name__] = type(delegate)
        type_hints = TraceGuardLangChainTool._resolved_type_hints(executor, globalns, localns)
        config_param = _get_runnable_config_param(executor)
        fields: dict[str, tuple[Any, Any]] = {}
        for parameter in signature(executor).parameters.values():
            if parameter.name in {config_param, "run_manager"}:
                continue
            if parameter.kind in {Parameter.VAR_POSITIONAL, Parameter.VAR_KEYWORD}:
                continue
            annotation = type_hints.get(parameter.name, Any)
            default = ... if parameter.default is Parameter.empty else parameter.default
            fields[parameter.name] = (SkipValidation[annotation], default)
        model = create_model(
            f"{delegate.name}Input",
            __base__=_SchemaLessToolInput,
            **fields,
        )
        model.model_rebuild(_types_namespace={**globalns, **localns})
        return model

    @staticmethod
    def _resolved_type_hints(
        executor: Callable[..., Any],
        globalns: dict[str, Any],
        localns: dict[str, Any],
    ) -> dict[str, Any]:
        try:
            return get_type_hints(executor, globalns=globalns, localns=localns, include_extras=True)
        except (NameError, TypeError):
            resolved: dict[str, Any] = {}
            for name, annotation in getattr(executor, "__annotations__", {}).items():
                holder = type("_TypeHint", (), {"__annotations__": {name: annotation}})
                try:
                    resolved.update(
                        get_type_hints(holder, globalns=globalns, localns=localns, include_extras=True)
                    )
                except (NameError, TypeError):
                    continue
            return resolved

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


def _resolved_framework_version(packages: tuple[str, ...]) -> str:
    resolved: list[str] = []
    for package in packages:
        try:
            package_version = metadata_version(package)
        except Exception as exc:
            raise RuntimeError(
                f"TraceGuard cannot resolve required framework version metadata: {package} ({type(exc).__name__})."
            ) from None
        if not isinstance(package_version, str) or not package_version.strip():
            raise RuntimeError(f"TraceGuard cannot resolve required framework version metadata: {package}.")
        resolved.append(f"{package}=={package_version.strip()}")
    return ";".join(resolved)


def _identity_or_fallback(value: Any, prefix: str) -> str:
    if isinstance(value, str) and value.strip():
        return value
    return f"{prefix}-{uuid4().hex}"
