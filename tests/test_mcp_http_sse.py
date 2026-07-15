from __future__ import annotations

import codecs
from dataclasses import FrozenInstanceError
import json
import unittest
from unittest.mock import patch

from traceguard.mcp_http_sse import (
    IncrementalSSEParser,
    SSEEvent,
    is_keepalive,
    json_rpc_from_event,
)
from traceguard.mcp_http import (
    _first_sse_json_payload,
    _parse_http_mcp_payload,
    _sse_json_payloads,
)
from traceguard.mcp_http_types import MCPHTTPProtocolError


class IncrementalSSEParserTests(unittest.TestCase):
    def test_every_byte_split_produces_the_same_business_event(self) -> None:
        stream = (
            ": transport ready\r\n"
            "\r\n"
            "event: message\r\n"
            "id: event-7\r\n"
            "retry: 2500\r\n"
            'data: {"jsonrpc":"2.0",\r\n'
            'data: "id":"中文","result":{"ok":true}}\r\n'
            "\r\n"
        ).encode("utf-8")
        expected = self._parse(stream)

        for split in range(len(stream) + 1):
            with self.subTest(split=split):
                parser = IncrementalSSEParser()
                actual = parser.feed(stream[:split]) + parser.feed(stream[split:])
                actual += parser.finalize()
                self.assertEqual(actual, expected)

        self.assertEqual(len(expected), 2)
        self.assertTrue(expected[0].comment)
        event = expected[1]
        self.assertEqual(event.event, "message")
        self.assertEqual(event.id, "event-7")
        self.assertEqual(event.retry_ms, 2500)
        self.assertEqual(
            event.data,
            '{"jsonrpc":"2.0",\n"id":"中文","result":{"ok":true}}',
        )
        self.assertEqual(json_rpc_from_event(event)["id"], "中文")

    def test_targeted_chunk_boundaries_preserve_events(self) -> None:
        stream = "event: message\r\ndata: 中文\r\n\r\n".encode("utf-8")
        expected = [SSEEvent(data="中文")]
        boundaries = {
            "utf8": stream.index("中文".encode("utf-8")) + 1,
            "crlf": stream.index(b"\r\n") + 1,
            "field": 3,
            "colon": stream.index(b":") + 1,
            "blank": len(stream) - 1,
        }
        for name, split in boundaries.items():
            with self.subTest(boundary=name):
                parser = IncrementalSSEParser()
                self.assertEqual(parser.feed(stream[:split]) + parser.feed(stream[split:]), expected)

    def test_line_endings_colonless_fields_and_data_value_rules(self) -> None:
        parser = IncrementalSSEParser()
        events = parser.feed(
            b"event: custom\r"
            b"id\n"
            b"retry: 15\r\n"
            b"data:first\n"
            b"data: second\r"
            b"data:  two-spaces\r\n"
            b"\r"
        )
        self.assertEqual(
            events,
            [
                SSEEvent(
                    event="custom",
                    data="first\nsecond\n two-spaces",
                    id="",
                    retry_ms=15,
                )
            ],
        )

        self.assertEqual(
            IncrementalSSEParser().feed(b"data\n\n"),
            [SSEEvent(data="")],
        )

    def test_keepalive_classification_is_a_strict_allowlist(self) -> None:
        keepalives = [
            SSEEvent(comment=True),
            SSEEvent(data=""),
            SSEEvent(event="ping", data=""),
            SSEEvent(event="keepalive", data='{"type":"keepalive"}'),
            SSEEvent(data='{"type":"keepalive"}'),
        ]
        business = [
            SSEEvent(data='{"jsonrpc":"2.0","id":1,"result":{}}'),
            SSEEvent(data='{"jsonrpc":"2.0","id":1,"method":"ping"}'),
            SSEEvent(data='{"jsonrpc":"2.0","method":"notifications/progress"}'),
            SSEEvent(data='{"type":"keepalive","extra":true}'),
            SSEEvent(event="message", data="keepalive"),
        ]
        for event in keepalives:
            with self.subTest(event=event):
                self.assertTrue(is_keepalive(event))
        for event in business:
            with self.subTest(event=event):
                self.assertFalse(is_keepalive(event))

    def test_keepalive_classification_decodes_escaped_type_key(self) -> None:
        self._assert_keepalive_is_filtered('{"t\\u0079pe":"keepalive"}')

    def test_keepalive_classification_decodes_escaped_type_value(self) -> None:
        self._assert_keepalive_is_filtered('{"type":"keep\\u0061live"}')

    def test_keepalive_classification_allows_large_json_whitespace(self) -> None:
        payload = " " * 300 + '{"type":"keepalive"}' + " " * 300
        self._assert_keepalive_is_filtered(payload)

    def test_keepalive_classification_rejects_oversize_before_scanning(self) -> None:
        with (
            patch(
                "traceguard.mcp_http_sse.next",
                side_effect=AssertionError("oversize input was scanned"),
                create=True,
            ),
            patch(
                "traceguard.mcp_http_sse._bounded_json_loads",
                side_effect=AssertionError("oversize input reached JSON loader"),
            ),
        ):
            self.assertFalse(is_keepalive(SSEEvent(data=" " * 20_000_000)))

    def test_id_nul_and_retry_validation_and_clamping(self) -> None:
        parser = IncrementalSSEParser(min_retry_ms=10, max_retry_ms=100)
        events = parser.feed(
            b"id: accepted\nid: ignored\x00value\nretry: -1\nretry: nope\nretry: 0\ndata: one\n\n"
            b"retry: 999999\ndata: two\n\n"
        )
        self.assertEqual(
            events,
            [
                SSEEvent(data="one", id="accepted", retry_ms=10),
                SSEEvent(data="two", retry_ms=100),
            ],
        )

    def test_retry_with_too_many_digits_is_clamped(self) -> None:
        retry = b"9" * 5000
        parser = IncrementalSSEParser(max_event_bytes=10_000)

        self.assertEqual(
            parser.feed(b"retry: " + retry + b"\ndata: value\n\n"),
            [SSEEvent(data="value", retry_ms=30_000)],
        )

    def test_constructor_and_feed_reject_invalid_types_and_ranges(self) -> None:
        invalid_options = [
            {"max_event_bytes": 0},
            {"max_event_bytes": True},
            {"min_retry_ms": 0},
            {"min_retry_ms": True},
            {"max_retry_ms": 0},
            {"max_retry_ms": True},
            {"min_retry_ms": 20, "max_retry_ms": 10},
        ]
        for options in invalid_options:
            with self.subTest(options=options), self.assertRaises((TypeError, ValueError)):
                IncrementalSSEParser(**options)

        parser = IncrementalSSEParser()
        with self.assertRaises(TypeError):
            parser.feed("data: no\n\n")  # type: ignore[arg-type]
        self.assertEqual(parser.feed(bytearray(b"data: yes\n\n")), [SSEEvent(data="yes")])

    def test_protocol_failures_are_redacted(self) -> None:
        secret = "DO-NOT-LEAK-RAW-EVENT"
        cases = [
            lambda: IncrementalSSEParser().feed(b"data: \xff\n\n"),
            lambda: json_rpc_from_event(SSEEvent(data=f"not-json-{secret}")),
            lambda: json_rpc_from_event(SSEEvent(data=json.dumps([secret]))),
            lambda: IncrementalSSEParser(max_event_bytes=4).feed(
                f"data: {secret}\n\n".encode()
            ),
        ]
        for operation in cases:
            with self.subTest(operation=operation), self.assertRaises(MCPHTTPProtocolError) as raised:
                operation()
            self.assertNotIn(secret, str(raised.exception))

    def test_event_size_limit_applies_to_non_data_fields(self) -> None:
        for stream in (b"id: 12345\n\n", b": 12345\n\n", b"event: 12345\n\n"):
            with self.subTest(stream=stream), self.assertRaises(MCPHTTPProtocolError):
                IncrementalSSEParser(max_event_bytes=4).feed(stream)

    def test_large_unterminated_chunk_is_decoded_and_buffered_in_bounded_parts(self) -> None:
        decoder_factory = codecs.getincrementaldecoder("utf-8")
        decoded_sizes: list[int] = []

        class RecordingDecoder:
            def __init__(self, *, errors: str) -> None:
                self._decoder = decoder_factory(errors=errors)

            def decode(self, chunk: bytes, final: bool = False) -> str:
                decoded_sizes.append(len(chunk))
                return self._decoder.decode(chunk, final=final)

        with patch(
            "traceguard.mcp_http_sse.codecs.getincrementaldecoder",
            return_value=RecordingDecoder,
        ):
            parser = IncrementalSSEParser(max_event_bytes=16)
            with self.assertRaises(MCPHTTPProtocolError):
                parser.feed(b"x" * 3_000_000)

        self.assertLessEqual(max(decoded_sizes), 4096)
        self.assertLess(sum(decoded_sizes), 1024)
        self.assertLessEqual(parser._line_bytes, 23)
        self.assertLessEqual(len(parser._line), 2)

    def test_string_and_byte_subclasses_are_not_invoked(self) -> None:
        class HostileStr(str):
            def encode(self, *args: object, **kwargs: object) -> bytes:
                raise AssertionError("hostile encode invoked")

            def __eq__(self, other: object) -> bool:
                raise AssertionError("hostile comparison invoked")

        class HostileBytes(bytes):
            def __bytes__(self) -> bytes:
                raise AssertionError("hostile bytes conversion invoked")

        self.assertFalse(is_keepalive(SSEEvent(data=HostileStr(""))))
        with self.assertRaises(MCPHTTPProtocolError):
            json_rpc_from_event(SSEEvent(data=HostileStr("{}")))
        with self.assertRaises(TypeError):
            IncrementalSSEParser().feed(HostileBytes(b"data: value\n\n"))
        with self.assertRaises(TypeError):
            _sse_json_payloads(HostileStr("data: {}\n\n"))

    def test_buffered_http_sse_rejects_invalid_utf8_without_leaking_data(self) -> None:
        secret = b"TOP-SECRET-SSE-DATA"

        with self.assertRaises(MCPHTTPProtocolError) as raised:
            _parse_http_mcp_payload(b"data: \xff" + secret + b"\n\n", "text/event-stream")

        self.assertNotIn(secret.decode("ascii"), str(raised.exception))

    def test_buffered_http_sse_rejects_invalid_json_and_non_objects_safely(self) -> None:
        secret = "TOP-SECRET-BUSINESS-DATA"
        streams = [
            f"data: not-json-{secret}\n\n".encode("utf-8"),
            f"data: {json.dumps([secret])}\n\n".encode("utf-8"),
        ]

        for stream in streams:
            with self.subTest(stream=stream):
                with self.assertRaises(MCPHTTPProtocolError) as raised:
                    _parse_http_mcp_payload(stream, "text/event-stream")
                self.assertNotIn(secret, str(raised.exception))

    def test_buffered_helpers_dispatch_trailing_event_without_blank_line(self) -> None:
        text = 'data: {"jsonrpc":"2.0"}'

        self.assertEqual(_first_sse_json_payload(text), '{"jsonrpc":"2.0"}')
        self.assertEqual(
            _parse_http_mcp_payload(text.encode("utf-8"), "text/event-stream"),
            {"jsonrpc": "2.0"},
        )

    def test_json_rpc_parser_accepts_response_request_and_notification_objects(self) -> None:
        payloads = [
            '{"jsonrpc":"2.0","id":1,"result":{}}',
            '{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
            '{"jsonrpc":"2.0","method":"notifications/initialized"}',
        ]
        for payload in payloads:
            with self.subTest(payload=payload):
                self.assertEqual(json_rpc_from_event(SSEEvent(data=payload)), json.loads(payload))

    def test_json_loader_bounds_nesting_and_ignores_brackets_in_strings(self) -> None:
        deeply_nested = '{"jsonrpc":"2.0","result":' + "[" * 2000 + "0" + "]" * 2000 + "}"
        with self.assertRaises(MCPHTTPProtocolError) as raised:
            json_rpc_from_event(SSEEvent(data=deeply_nested))
        self.assertNotIn("[[[[", str(raised.exception))

        brackets_in_string = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 'escaped quote: "' + "[" * 2000 + "}" * 2000,
                "result": {},
            }
        )
        self.assertEqual(
            json_rpc_from_event(SSEEvent(data=brackets_in_string))["result"],
            {},
        )
        self.assertFalse(is_keepalive(SSEEvent(event="ping", data=deeply_nested)))

    def test_json_loader_bounds_numbers_and_rejects_non_finite_values(self) -> None:
        accepted_integer = "9" * 256
        self.assertEqual(
            json_rpc_from_event(
                SSEEvent(data=f'{{"jsonrpc":"2.0","id":{accepted_integer},"result":{{}}}}')
            )["id"],
            int(accepted_integer),
        )

        invalid_values = [
            "9" * 257,
            "NaN",
            "Infinity",
            "-Infinity",
            "1e999",
            "0." + "1" * 129,
        ]
        for value in invalid_values:
            with self.subTest(value=value), self.assertRaises(MCPHTTPProtocolError):
                json_rpc_from_event(
                    SSEEvent(data=f'{{"jsonrpc":"2.0","id":1,"result":{value}}}')
                )

        self.assertFalse(is_keepalive(SSEEvent(data='{"type":"keepalive","x":NaN}')))

    def test_json_loader_bounds_total_utf8_bytes(self) -> None:
        data = '{"jsonrpc":"2.0","result":"' + "x" * 1_048_576 + '"}'
        with self.assertRaises(MCPHTTPProtocolError):
            json_rpc_from_event(SSEEvent(data=data))

    def test_buffered_http_sse_converts_excessive_json_depth_to_protocol_error(self) -> None:
        secret = "DEEP-SECRET"
        payload = '{"jsonrpc":"2.0","result":' + "[" * 2000 + f'"{secret}"' + "]" * 2000 + "}"
        stream = f"data: {payload}\n\n".encode("utf-8")

        with self.assertRaises(MCPHTTPProtocolError) as raised:
            _parse_http_mcp_payload(stream, "text/event-stream")
        self.assertNotIn(secret, str(raised.exception))

    def test_finalize_discards_partial_event_and_rejects_incomplete_utf8(self) -> None:
        complete = IncrementalSSEParser()
        self.assertEqual(complete.feed(b"data: dispatched\n\n"), [SSEEvent(data="dispatched")])
        self.assertEqual(complete.finalize(), [])
        with self.assertRaises(MCPHTTPProtocolError):
            complete.feed(b"data: later\n\n")

        partial = IncrementalSSEParser()
        self.assertEqual(partial.feed(b"data: discarded"), [])
        self.assertEqual(partial.finalize(), [])

        incomplete = IncrementalSSEParser()
        incomplete.feed(b"data: \xe4")
        with self.assertRaises(MCPHTTPProtocolError):
            incomplete.finalize()

    def test_event_is_immutable_and_state_resets_between_events(self) -> None:
        event = SSEEvent(data="value")
        with self.assertRaises(FrozenInstanceError):
            event.data = "changed"  # type: ignore[misc]

        parser = IncrementalSSEParser()
        self.assertEqual(
            parser.feed(b"event: custom\nid: first\nretry: 20\ndata: one\n\ndata: two\n\n"),
            [
                SSEEvent(event="custom", data="one", id="first", retry_ms=20),
                SSEEvent(data="two"),
            ],
        )

    @staticmethod
    def _parse(stream: bytes) -> list[SSEEvent]:
        parser = IncrementalSSEParser()
        return parser.feed(stream) + parser.finalize()

    def _assert_keepalive_is_filtered(self, keepalive_payload: str) -> None:
        business_payload = '{"jsonrpc":"2.0","id":"business","result":{}}'
        self.assertTrue(is_keepalive(SSEEvent(data=keepalive_payload)))
        self.assertEqual(
            _sse_json_payloads(
                f"data: {keepalive_payload}\n\ndata: {business_payload}\n\n"
            ),
            [business_payload],
        )


if __name__ == "__main__":
    unittest.main()
