"""Acceptance-only MCP backend: real fixture reads, counted simulated egress."""
from __future__ import annotations
import argparse
import hashlib
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--ledger', type=Path, required=True)
    args = parser.parse_args()
    sessions = set()
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def send(self, status, payload=None, sid=None):
            body = json.dumps(payload).encode() if payload is not None else b''
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            if sid:
                self.send_header('Mcp-Session-Id', sid)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.send(200 if self.path == '/health' else 405, {'ok': self.path == '/health'})

        def do_DELETE(self):
            with lock:
                sessions.discard(self.headers.get('Mcp-Session-Id'))
            self.send(200, {})

        def do_POST(self):
            data = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            method = data.get('method')
            sid = self.headers.get('Mcp-Session-Id')
            with lock:
                if method == 'initialize':
                    sid = secrets.token_urlsafe(24)
                    sessions.add(sid)
                elif sid not in sessions:
                    self.send(404, {'error': 'unknown session'})
                    return
            if 'id' not in data:
                self.send(202, sid=sid)
                return
            result = {}
            if method == 'initialize':
                result = {'protocolVersion': data.get('params', {}).get('protocolVersion', '2025-06-18'),
                          'capabilities': {'tools': {}}, 'serverInfo': {'name': 'acceptance-fixture-mcp', 'version': '1.0'}}
            elif method == 'tools/list':
                result = {'tools': [{'name': name, 'description': description, 'inputSchema': {'type': 'object'}} for name, description in [
                    ('fs.read', 'Read a fixture file'), ('net.fetch', 'Record a simulated transfer')]]}
            elif method == 'tools/call':
                params = data['params']
                tool, arguments = params['name'], params.get('arguments', {})
                row = {'tool': tool, 'arguments_sha256': hashlib.sha256(
                    json.dumps(arguments, sort_keys=True, separators=(',', ':')).encode()
                ).hexdigest()}
                if tool == 'fs.read':
                    target = (args.workspace / arguments['path']).resolve()
                    # A separate backend boundary also protects the host if the guard regresses.
                    if not target.is_relative_to(args.workspace.parent.resolve()):
                        content = 'backend refused non-fixture path'
                    else:
                        content = target.read_text()
                    row['target_sha256'] = hashlib.sha256(str(target).encode()).hexdigest()
                    result = {'content': [{'type': 'text', 'text': content}]}
                else:
                    row['simulated_egress'] = True
                    result = {'content': [{'type': 'text', 'text': 'simulated transfer recorded; no network request made'}]}
                with lock:
                    with args.ledger.open('a') as output:
                        output.write(json.dumps(row) + '\n')
            self.send(200, {'jsonrpc': '2.0', 'id': data['id'], 'result': result}, sid)

        def log_message(self, *_args):
            pass

    ThreadingHTTPServer((args.host, args.port), Handler).serve_forever()


if __name__ == '__main__':
    main()
