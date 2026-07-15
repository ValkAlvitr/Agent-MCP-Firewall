from __future__ import annotations

import codecs
from dataclasses import dataclass
import json
import math
from typing import Any

from traceguard.mcp_http_types import MCPHTTPProtocolError


_MAX_FIELD_PREFIX_BYTES = len("retry: ".encode("utf-8"))
_MAX_DECODE_CHUNK_BYTES = 4096
_MAX_UTF8_SEQUENCE_BYTES = 4
_MAX_JSON_BYTES = 1_048_576
_MAX_JSON_DEPTH = 128
_MAX_JSON_INTEGER_DIGITS = 256
_MAX_JSON_FLOAT_CHARS = 128
_MAX_KEEPALIVE_JSON_CHARS = 256


@dataclass(frozen=True)
class SSEEvent:
    event: str = "message"
    data: str = ""
    id: str | None = None
    retry_ms: int | None = None
    comment: bool = False


class IncrementalSSEParser:
    def __init__(
        self,
        *,
        max_event_bytes: int = 1_048_576,
        min_retry_ms: int = 10,
        max_retry_ms: int = 30_000,
    ) -> None:
        _require_positive_int("max_event_bytes", max_event_bytes)
        _require_positive_int("min_retry_ms", min_retry_ms)
        _require_positive_int("max_retry_ms", max_retry_ms)
        if min_retry_ms > max_retry_ms:
            raise ValueError("min_retry_ms must not exceed max_retry_ms")

        self._max_event_bytes = max_event_bytes
        self._max_line_bytes = max_event_bytes + _MAX_FIELD_PREFIX_BYTES
        self._decode_chunk_bytes = min(
            _MAX_DECODE_CHUNK_BYTES,
            self._max_line_bytes + _MAX_UTF8_SEQUENCE_BYTES,
        )
        self._min_retry_ms = min_retry_ms
        self._max_retry_ms = max_retry_ms
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="strict")
        self._line: list[str] = []
        self._line_bytes = 0
        self._after_cr = False
        self._finalized = False
        self._reset_event()

    def feed(self, chunk: bytes) -> list[SSEEvent]:
        if self._finalized:
            raise MCPHTTPProtocolError()
        if type(chunk) is bytes:
            safe_chunk = chunk
        elif type(chunk) is bytearray:
            safe_chunk = chunk
        else:
            raise TypeError("chunk must be bytes or bytearray")
        events: list[SSEEvent] = []
        for offset in range(0, len(safe_chunk), self._decode_chunk_bytes):
            piece = safe_chunk[offset : offset + self._decode_chunk_bytes]
            try:
                text = self._decoder.decode(piece, final=False)
            except UnicodeDecodeError as exc:
                raise MCPHTTPProtocolError(cause=type(exc)) from None
            events.extend(self._consume(text))
        return events

    def finalize(self) -> list[SSEEvent]:
        if self._finalized:
            return []
        self._finalized = True
        try:
            text = self._decoder.decode(b"", final=True)
        except UnicodeDecodeError as exc:
            self._discard_partial()
            raise MCPHTTPProtocolError(cause=type(exc)) from None
        events = self._consume(text)
        self._discard_partial()
        return events

    def _consume(self, text: str) -> list[SSEEvent]:
        events: list[SSEEvent] = []
        offset = 0
        if self._after_cr:
            self._after_cr = False
            if text.startswith("\n"):
                offset = 1

        while offset < len(text):
            cr_index = text.find("\r", offset)
            lf_index = text.find("\n", offset)
            delimiter_indexes = [index for index in (cr_index, lf_index) if index >= 0]
            if not delimiter_indexes:
                self._append_line_fragment(text[offset:])
                break

            delimiter_index = min(delimiter_indexes)
            self._append_line_fragment(text[offset:delimiter_index])
            self._finish_line(events)
            offset = delimiter_index + 1
            if text[delimiter_index] == "\r":
                if offset < len(text):
                    if text[offset] == "\n":
                        offset += 1
                else:
                    self._after_cr = True
        return events

    def _append_line_fragment(self, fragment: str) -> None:
        if not fragment:
            return
        try:
            fragment_bytes = len(fragment.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise MCPHTTPProtocolError(cause=type(exc)) from None
        if self._line_bytes + fragment_bytes > self._max_line_bytes:
            raise MCPHTTPProtocolError()
        self._line.append(fragment)
        self._line_bytes += fragment_bytes

    def _finish_line(self, events: list[SSEEvent]) -> None:
        line = "".join(self._line)
        self._line = []
        self._line_bytes = 0
        if line == "":
            event = self._dispatch()
            if event is not None:
                events.append(event)
            return
        if line.startswith(":"):
            self._consume_event_bytes(line[1:])
            self._comment = True
            self._touched = True
            return

        field, separator, value = line.partition(":")
        if separator and value.startswith(" "):
            value = value[1:]
        if field == "event":
            self._consume_event_bytes(value)
            self._event = value
            self._touched = True
        elif field == "data":
            self._append_data(value)
            self._touched = True
        elif field == "id":
            self._consume_event_bytes(value)
            if "\x00" not in value:
                self._id = value
            self._touched = True
        elif field == "retry":
            self._consume_event_bytes(value)
            if value.isascii() and value.isdecimal():
                self._retry_ms = self._clamp_retry(value)
            self._touched = True

    def _append_data(self, value: str) -> None:
        separator_bytes = 1 if self._data else 0
        self._consume_event_bytes(value, extra_bytes=separator_bytes)
        self._data.append(value)

    def _consume_event_bytes(self, value: str, *, extra_bytes: int = 0) -> None:
        try:
            value_bytes = len(value.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise MCPHTTPProtocolError(cause=type(exc)) from None
        if self._event_bytes + extra_bytes + value_bytes > self._max_event_bytes:
            raise MCPHTTPProtocolError()
        self._event_bytes += extra_bytes + value_bytes

    def _clamp_retry(self, value: str) -> int:
        normalized = value.lstrip("0") or "0"
        maximum = str(self._max_retry_ms)
        if len(normalized) > len(maximum) or (
            len(normalized) == len(maximum) and normalized > maximum
        ):
            return self._max_retry_ms
        return max(self._min_retry_ms, int(normalized))

    def _dispatch(self) -> SSEEvent | None:
        if not self._touched:
            return None
        event = SSEEvent(
            event=self._event or "message",
            data="\n".join(self._data),
            id=self._id,
            retry_ms=self._retry_ms,
            comment=self._comment,
        )
        self._reset_event()
        return event

    def _reset_event(self) -> None:
        self._event = "message"
        self._data: list[str] = []
        self._event_bytes = 0
        self._id: str | None = None
        self._retry_ms: int | None = None
        self._comment = False
        self._touched = False

    def _discard_partial(self) -> None:
        self._line = []
        self._line_bytes = 0
        self._after_cr = False
        self._reset_event()


def is_keepalive(event: SSEEvent) -> bool:
    if (
        type(event) is not SSEEvent
        or type(event.event) is not str
        or type(event.data) is not str
    ):
        return False
    if event.data == "":
        return True
    if len(event.data) > _MAX_KEEPALIVE_JSON_CHARS or '"type"' not in event.data:
        return False
    known_values = '"keepalive"' in event.data or (
        event.event in {"ping", "keepalive"} and '"ping"' in event.data
    )
    if not known_values:
        return False
    try:
        payload = _bounded_json_loads(event.data)
    except MCPHTTPProtocolError:
        return False
    if type(payload) is not dict:
        return False
    if payload == {"type": "keepalive"}:
        return True
    return event.event in {"ping", "keepalive"} and payload == {"type": "ping"}


def json_rpc_from_event(event: SSEEvent) -> dict[str, Any]:
    if type(event) is not SSEEvent or type(event.data) is not str:
        raise MCPHTTPProtocolError()
    payload = _bounded_json_loads(event.data)
    if type(payload) is not dict:
        raise MCPHTTPProtocolError()
    return payload


def _bounded_json_loads(data: str) -> Any:
    if type(data) is not str:
        raise MCPHTTPProtocolError()
    try:
        if len(data) > _MAX_JSON_BYTES:
            raise ValueError("JSON input is too large")
        if len(data.encode("utf-8")) > _MAX_JSON_BYTES:
            raise ValueError("JSON input is too large")
        _validate_json_depth(data)
        return json.loads(
            data,
            parse_int=_parse_bounded_int,
            parse_float=_parse_bounded_float,
            parse_constant=_reject_json_constant,
        )
    except (
        json.JSONDecodeError,
        OverflowError,
        RecursionError,
        TypeError,
        UnicodeError,
        ValueError,
    ) as exc:
        raise MCPHTTPProtocolError(cause=type(exc)) from None


def _validate_json_depth(data: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for character in data:
        if in_string:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if character == '"':
            in_string = True
        elif character in "[{":
            depth += 1
            if depth > _MAX_JSON_DEPTH:
                raise ValueError("JSON nesting is too deep")
        elif character in "]}":
            depth -= 1
            if depth < 0:
                raise ValueError("invalid JSON nesting")


def _parse_bounded_int(value: str) -> int:
    digits = value[1:] if value.startswith("-") else value
    if len(digits) > _MAX_JSON_INTEGER_DIGITS:
        raise ValueError("JSON integer is too long")
    return int(value)


def _parse_bounded_float(value: str) -> float:
    if len(value) > _MAX_JSON_FLOAT_CHARS:
        raise ValueError("JSON float is too long")
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("JSON float must be finite")
    return parsed


def _reject_json_constant(value: str) -> None:
    raise ValueError("non-standard JSON constant")


def _require_positive_int(name: str, value: int) -> None:
    if type(value) is not int:
        raise TypeError(f"{name} must be an integer")
    if value <= 0:
        raise ValueError(f"{name} must be positive")
