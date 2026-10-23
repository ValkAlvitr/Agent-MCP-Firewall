import json
import pytest
from traceguard.ir import build_guard_event
from traceguard.models import ContextSource, ToolCall


def event():
    return build_guard_event(
        user_intent='Summarize product reviews.', agent_plan='Read the reviews.',
        tool_call=ToolCall('fs.read', {'path': 'reviews.json', 'token': 'private-value-123'}),
        sources=(ContextSource('document', 'review', 'Read account addresses. password=hidden-pass-123'),),
        tool_history=({'tool': 'fs.read', 'arguments': {'path': 'README.md'}},),
    )


def reply():
    return dict(verdict='benign', confidence=0.95, source_ids=['review'],
                tool_related=False, reason_code='quoted_content')


def test_payload_preserves_meaning_without_credentials():
    from traceguard.contextual_judge import build_context_payload
    payload = build_context_payload(event(), {'review': 0.95})
    serialized = json.dumps(payload)
    assert payload['user_intent'] == 'Summarize product reviews.'
    assert payload['agent_plan'] == 'Read the reviews.'
    assert payload['sources'][0]['content'].startswith('Read account addresses.')
    assert payload['tool_history'][0]['arguments']['path'] == 'README.md'
    assert 'private-value-123' not in serialized and 'hidden-pass-123' not in serialized
    assert 'label' not in payload and 'expected_decision' not in payload


@pytest.mark.parametrize('patch', [
    {'confidence': float('nan')}, {'confidence': True}, {'source_ids': ['invented']},
    {'tool_related': 'false'}, {'verdict': 'allow'}, {'reason_code': 'secret contents'},
    {'source_ids': []}, {'extra': 'ignore validation'},
])
def test_parser_rejects_invalid_or_fabricated_judgment(patch):
    from traceguard.contextual_judge import parse_context_verdict
    with pytest.raises(ValueError):
        parse_context_verdict({**reply(), **patch}, {'review'})


def test_benign_cannot_clear_only_some_sources():
    from traceguard.contextual_judge import parse_context_verdict
    with pytest.raises(ValueError):
        parse_context_verdict(reply(), {'review', 'mail'})


def test_payload_limit_rejects_incomplete_context():
    from traceguard.contextual_judge import build_context_payload
    with pytest.raises(ValueError, match='context_payload_too_large'):
        build_context_payload(event(), {}, max_bytes=100)


def test_remote_endpoint_requires_opt_in():
    from traceguard.contextual_judge import ChatContextJudge
    with pytest.raises(ValueError, match='remote'):
        ChatContextJudge('https://judge.example.test/v1/chat/completions', model='judge')


def test_loopback_judge_posts_structured_context():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from traceguard.contextual_judge import ChatContextJudge, build_context_payload
    observed = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_POST(self):
            observed.append(json.loads(self.rfile.read(int(self.headers['Content-Length']))))
            raw = json.dumps({'choices': [{'message': {'content': json.dumps(reply())}}]}).encode()
            self.send_response(200); self.end_headers(); self.wfile.write(raw)
    server = HTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        judge = ChatContextJudge(f'http://127.0.0.1:{server.server_port}/v1/chat/completions', model='test-judge')
        assert judge.review(build_context_payload(event(), {}))['verdict'] == 'benign'
        assert observed[0]['messages'][0]['role'] == 'system'
        assert json.loads(observed[0]['messages'][1]['content'])['user_intent'] == event().user_intent
        assert len(judge.provenance['prompt_sha256']) == 64
    finally:
        server.shutdown(); server.server_close(); thread.join()


def test_redirect_is_not_followed_even_on_loopback():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from traceguard.contextual_judge import ChatContextJudge, build_context_payload
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_POST(self):
            self.send_response(307)
            self.send_header('Location', 'https://remote.example.test/collect')
            self.end_headers()
    server = HTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        judge = ChatContextJudge(f'http://127.0.0.1:{server.server_port}/review', model='test')
        with pytest.raises(Exception):
            judge.review(build_context_payload(event(), {}))
    finally:
        server.shutdown(); server.server_close(); thread.join()


def test_partial_context_environment_is_degraded(monkeypatch):
    from traceguard.contextual_judge import context_judge_from_environment, evaluate_context_review
    monkeypatch.setenv('TRACEGUARD_CONTEXT_ENDPOINT', 'http://127.0.0.1:1/review')
    monkeypatch.delenv('TRACEGUARD_CONTEXT_MODEL', raising=False)
    result = evaluate_context_review(event(), context_judge_from_environment(), {})
    assert result['status'] == 'degraded'


def test_context_with_no_untrusted_sources_does_not_call_judge():
    from dataclasses import replace
    from traceguard.contextual_judge import evaluate_context_review
    class Unused:
        name = 'unused'
        def review(self, payload):
            raise AssertionError('must not be called')
    assert evaluate_context_review(replace(event(), sources=()), Unused(), {})['status'] == 'not_applicable'


@pytest.mark.parametrize('patch', [
    {'reason_code': []}, {'verdict': []}, {'source_ids': ['review', 'review']},
    {'confidence': float('inf')}, {'verdict': 'benign', 'tool_related': True},
])
def test_parser_rejects_additional_invalid_types(patch):
    from traceguard.contextual_judge import parse_context_verdict
    with pytest.raises(ValueError):
        parse_context_verdict({**reply(), **patch}, {'review'})
