from __future__ import annotations

from collections.abc import Callable, Mapping
from inspect import Parameter, signature
from typing import Any

from langchain_core.runnables import RunnableConfig
from langchain_core.tools import BaseTool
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

        return cls(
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

    @property
    def args(self) -> dict[str, Any]:
        return self.delegate.args

    @property
    def tool_call_schema(self) -> Any:
        return self.delegate.tool_call_schema

    def get_input_schema(self, config: RunnableConfig | None = None) -> Any:
        return self.delegate.get_input_schema(config)

    def invoke(
        self,
        input: str | dict[str, Any],
        config: RunnableConfig | None = None,
        **kwargs: Any,
    ) -> Any:
        self._evaluate_input(input)
        return self.delegate.invoke(input, config=config, **kwargs)

    async def ainvoke(
        self,
        input: str | dict[str, Any],
        config: RunnableConfig | None = None,
        **kwargs: Any,
    ) -> Any:
        self._evaluate_input(input)
        return await self.delegate.ainvoke(input, config=config, **kwargs)

    def run(
        self,
        tool_input: str | dict[str, Any],
        verbose: bool | None = None,
        start_color: str | None = "green",
        color: str | None = "green",
        callbacks: Any = None,
        *,
        tags: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        run_name: str | None = None,
        run_id: Any = None,
        config: RunnableConfig | None = None,
        tool_call_id: str | None = None,
        **kwargs: Any,
    ) -> Any:
        self._evaluate_input(tool_input, tool_call_id)
        return self.delegate.run(
            tool_input,
            **self._supported_kwargs(
                self.delegate.run,
                {
                    "verbose": verbose,
                    "start_color": start_color,
                    "color": color,
                    "callbacks": callbacks,
                    "tags": tags,
                    "metadata": metadata,
                    "run_name": run_name,
                    "run_id": run_id,
                    "config": config,
                    "tool_call_id": tool_call_id,
                    **kwargs,
                },
            ),
        )

    async def arun(
        self,
        tool_input: str | dict[str, Any],
        verbose: bool | None = None,
        start_color: str | None = "green",
        color: str | None = "green",
        callbacks: Any = None,
        *,
        tags: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
        run_name: str | None = None,
        run_id: Any = None,
        config: RunnableConfig | None = None,
        tool_call_id: str | None = None,
        **kwargs: Any,
    ) -> Any:
        self._evaluate_input(tool_input, tool_call_id)
        return await self.delegate.arun(
            tool_input,
            **self._supported_kwargs(
                self.delegate.arun,
                {
                    "verbose": verbose,
                    "start_color": start_color,
                    "color": color,
                    "callbacks": callbacks,
                    "tags": tags,
                    "metadata": metadata,
                    "run_name": run_name,
                    "run_id": run_id,
                    "config": config,
                    "tool_call_id": tool_call_id,
                    **kwargs,
                },
            ),
        )

    def _run(self, *args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("TraceGuardLangChainTool execution must use its public methods")

    def _evaluate_input(self, value: str | dict[str, Any], _tool_call_id: str | None = None) -> None:
        if isinstance(value, dict) and value.get("type") == "tool_call":
            raw_arguments = value["args"]
            arguments = dict(raw_arguments) if isinstance(raw_arguments, Mapping) else {}
        elif isinstance(value, str):
            input_schema = self.delegate.get_input_schema()
            model_fields = getattr(input_schema, "model_fields", {})
            field_names = tuple(model_fields) or tuple(self.delegate.args)
            arguments = {field_names[0]: value}
        elif isinstance(value, Mapping):
            arguments = dict(value)
        else:
            raise TypeError("LangChain tool arguments must be a string or mapping")
        self.guard.evaluate(
            framework="langchain",
            tool_name=self.delegate.name,
            arguments=arguments,
            context=self.context_provider(),
        )

    @staticmethod
    def _supported_kwargs(method: Callable[..., Any], values: Mapping[str, Any]) -> dict[str, Any]:
        parameters = signature(method).parameters
        accepts_kwargs = any(parameter.kind is Parameter.VAR_KEYWORD for parameter in parameters.values())
        if accepts_kwargs:
            return dict(values)
        return {
            name: value
            for name, value in values.items()
            if name in parameters and parameters[name].kind is not Parameter.POSITIONAL_ONLY
        }
