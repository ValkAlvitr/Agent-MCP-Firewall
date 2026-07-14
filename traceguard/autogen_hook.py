from __future__ import annotations

import base64
import json
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from dataclasses import fields, is_dataclass, replace
from datetime import date, datetime, time, timedelta
from decimal import Decimal
from enum import Enum
from importlib.metadata import version as metadata_version
from pathlib import PurePath
from typing import Any
from uuid import UUID, uuid4

from autogen_core import CancellationToken
from autogen_core.tools import BaseTool, ToolSchema
from pydantic import AnyUrl, BaseModel, SecretBytes, SecretStr
from pydantic_core import MultiHostUrl, Url

from traceguard.agent_sdk import AgentFrameworkGuard, AgentSDKContext, TraceGuardBlockedToolCall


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
            args_type=compatibility["args_type"],
            return_type=compatibility["return_type"],
            name=compatibility["name"],
            description=compatibility["description"],
            strict=compatibility["_strict"],
        )
        self.delegate = delegate
        self.guard = guard
        self.context_provider = context_provider
        self.framework_version = _resolved_framework_version(("autogen-core", "autogen-agentchat"))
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

    @property
    def schema(self) -> ToolSchema:
        return self.delegate.schema

    @property
    def name(self) -> str:
        delegate = getattr(self, "delegate", None)
        return delegate.name if delegate is not None else self._name

    @property
    def description(self) -> str:
        delegate = getattr(self, "delegate", None)
        return delegate.description if delegate is not None else self._description

    def args_type(self) -> type[BaseModel]:
        delegate = getattr(self, "delegate", None)
        return delegate.args_type() if delegate is not None else self._args_type

    def return_type(self) -> type[Any]:
        delegate = getattr(self, "delegate", None)
        return delegate.return_type() if delegate is not None else self._return_type

    async def run(self, args: BaseModel, cancellation_token: CancellationToken) -> Any:
        context = self.context_provider()
        call_id = self._invocation_call_id.get()
        if not isinstance(context, AgentSDKContext):
            raise TraceGuardBlockedToolCall(
                framework="autogen",
                decision="block",
                risk="critical",
                reason="AutoGen tool context could not be safely resolved.",
                tool_name=self.delegate.name,
                call_id=call_id if isinstance(call_id, str) else "",
            )
        context = replace(
            context,
            framework_version=self.framework_version,
            run_id=_identity_or_fallback(context.run_id, "autogen-run"),
            call_id=(
                call_id
                if isinstance(call_id, str) and call_id.strip()
                else _identity_or_fallback(context.call_id, "autogen-call")
            ),
        )
        try:
            arguments = _guard_value(args)
            if not isinstance(arguments, Mapping):
                raise TypeError("AutoGen tool arguments must extract to a mapping")
        except Exception:
            raise TraceGuardBlockedToolCall(
                framework="autogen",
                decision="block",
                risk="critical",
                reason="AutoGen tool arguments could not be safely inspected.",
                tool_name=self.delegate.name,
                call_id=context.call_id,
            ) from None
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

    def return_value_as_string(self, value: Any) -> str:
        return self.delegate.return_value_as_string(value)

    def state_type(self) -> type[BaseModel] | None:
        return self.delegate.state_type()

    async def save_state_json(self) -> Mapping[str, Any]:
        return await self.delegate.save_state_json()

    async def load_state_json(self, state: Mapping[str, Any]) -> None:
        await self.delegate.load_state_json(state)

    @classmethod
    def _autogen_compatibility(cls, delegate: BaseTool[Any, Any]) -> dict[str, Any]:
        if not isinstance(delegate, BaseTool):
            raise TypeError("delegate must be an AutoGen BaseTool")
        if "run_json_stream" in delegate.__dict__ or callable(getattr(type(delegate), "run_json_stream", None)):
            raise RuntimeError(
                "AutoGen 0.7.x BaseTool compatibility check failed: "
                "streaming AutoGen tools cannot be represented by TraceGuardAutoGenTool."
            )
        if "run_json" in delegate.__dict__ or getattr(type(delegate), "run_json", None) is not BaseTool.run_json:
            raise RuntimeError(
                "AutoGen 0.7.x BaseTool compatibility check failed: "
                "delegate has a custom run_json override that cannot be preserved safely."
            )
        missing = [name for name in cls._COMPATIBILITY_ATTRIBUTES if not hasattr(delegate, name)]
        if missing:
            attributes = ", ".join(missing)
            raise RuntimeError(
                "AutoGen 0.7.x BaseTool compatibility check failed: "
                f"delegate is missing required attribute(s): {attributes}."
            )
        try:
            name = delegate.name
            description = delegate.description
            args_type = delegate.args_type()
            return_type = delegate.return_type()
        except Exception:
            raise RuntimeError(
                "AutoGen 0.7.x BaseTool compatibility check failed: "
                "delegate public metadata and type APIs must be accessible."
            ) from None
        if not isinstance(name, str) or not isinstance(description, str):
            raise RuntimeError(
                "AutoGen 0.7.x BaseTool compatibility check failed: "
                "delegate public name and description must be strings."
            )
        if not isinstance(args_type, type) or not issubclass(args_type, BaseModel):
            raise RuntimeError(
                "AutoGen 0.7.x BaseTool compatibility check failed: "
                "delegate public args_type must be a Pydantic BaseModel type."
            )
        return {
            **{attribute: getattr(delegate, attribute) for attribute in cls._COMPATIBILITY_ATTRIBUTES},
            "name": name,
            "description": description,
            "args_type": args_type,
            "return_type": return_type,
        }


def _guard_value(value: Any) -> Any:
    if isinstance(value, SecretStr):
        return _guard_value(value.get_secret_value())
    if isinstance(value, SecretBytes):
        return _guard_value(value.get_secret_value())
    if isinstance(value, BaseModel):
        extracted = {
            name: _guard_value(getattr(value, name))
            for name in type(value).model_fields
        }
        extracted.update(
            {name: _guard_value(item) for name, item in (value.model_extra or {}).items()}
        )
        return extracted
    if isinstance(value, Enum):
        return _guard_value(value.value)
    if is_dataclass(value) and not isinstance(value, type):
        return {field.name: _guard_value(getattr(value, field.name)) for field in fields(value)}
    if isinstance(value, Mapping):
        return {_guard_mapping_key(key): _guard_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_guard_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_guard_value(item) for item in value)
    if isinstance(value, (set, frozenset)):
        extracted = [_guard_value(item) for item in value]
        return sorted(extracted, key=_guard_sort_key)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (date, time)):
        return value.isoformat()
    if isinstance(value, timedelta):
        return ((value.days * 86_400) + value.seconds) * 1_000_000 + value.microseconds
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return "base64:" + base64.b64encode(raw).decode("ascii")
    if isinstance(value, (PurePath, AnyUrl, Url, MultiHostUrl)) or _is_pydantic_url(value):
        return str(value)
    if value is None or type(value) in (bool, int, float, str):
        return value
    raise TypeError(f"Unsupported AutoGen tool argument type: {type(value).__name__}")


def _guard_mapping_key(key: Any) -> Any:
    extracted = _guard_value(key)
    if extracted is None or type(extracted) in (bool, int, float, str):
        return extracted
    raise TypeError("AutoGen tool argument mappings require scalar keys")


def _guard_sort_key(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _is_pydantic_url(value: Any) -> bool:
    return any(
        base.__module__ == "pydantic.networks" and base.__name__ in {"_BaseUrl", "_BaseMultiHostUrl"}
        for base in type(value).__mro__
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
