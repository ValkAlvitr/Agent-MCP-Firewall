import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
import shlex
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen

from traceguard import cli, tool_bindings
from traceguard.gateway_http import build_gateway_handler
from traceguard.ir import build_guard_event
from traceguard.models import ToolCall
from traceguard.runtime import TraceGuardRuntime
from traceguard.store import AuditStore
from traceguard.tool_bindings import verify_tool_bindings


ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "traceguard_tool_bindings.v1"


def manifest(server="company-tools", tool="corp.open_document"):
    return {"schema_version": SCHEMA, "bindings": [{
        "tool": tool, "mcp_server": server, "capability": "fs.read",
        "argument_map": {"document_path": "path"},
    }]}


def request(path="README.md", tool="corp.open_document"):
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": {"document_path": path}}}


class ToolBindingConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name, "bindings.json")
        self.write(manifest())

    def write(self, document):
        self.path.write_text(json.dumps(document), encoding="utf-8")

    def load(self):
        loader = getattr(tool_bindings, "load_tool_bindings", None)
        self.assertTrue(callable(loader), "Strict operator manifest loader is missing")
        return loader(self.path)

    def test_loads_manifest_and_registry_digest_ignores_format_and_entry_order(self):
        document = manifest()
        document["bindings"].append(manifest(tool="corp.inspect_document")["bindings"][0])
        self.write(document)
        registry = self.load()
        document["bindings"].reverse()
        self.path.write_text(json.dumps(document, indent=4), encoding="utf-8")
        reordered = self.load()
        self.assertEqual(registry.binding_count, 2)
        self.assertEqual(registry.sha256, reordered.sha256)
        self.assertRegex(registry.sha256, r"^[0-9a-f]{64}$")
        resolved = registry.resolve(ToolCall("corp.open_document", {"document_path": "README.md"}, mcp_server="company-tools"))
        self.assertEqual(resolved.status, "bound")
        self.assertEqual(resolved.call.arguments, {"path": "README.md"})
        document["bindings"][0]["mcp_server"] = "different-server"
        self.write(document)
        self.assertNotEqual(registry.sha256, self.load().sha256)

    def test_rejects_malformed_or_ambiguous_manifests(self):
        invalid = [[], {}, {"schema_version": SCHEMA, "bindings": {}},
                   {"schema_version": "other.v1", "bindings": []},
                   {**manifest(), "trusted": True},
                   {"schema_version": SCHEMA, "bindings": [None]},
                   {"schema_version": SCHEMA, "bindings": [manifest()["bindings"][0]] * 2}]
        for field, value in (("tool", "fs.read"), ("mcp_server", ""),
                             ("capability", "unknown"), ("argument_map", []),
                             ("argument_map", {"document_path": "bogus"}),
                             ("argument_map", {"first": "path", "second": "path"}),
                             ("argument_map", {"document_path": 5}),
                             ("unexpected", "value")):
            item = manifest()
            item["bindings"][0][field] = value
            invalid.append(item)
        loader = getattr(tool_bindings, "load_tool_bindings", None)
        self.assertTrue(callable(loader), "Strict operator manifest loader is missing")
        for document in invalid:
            with self.subTest(document=document):
                self.write(document)
                with self.assertRaises(ValueError):
                    loader(self.path)

    def test_rejects_duplicate_json_keys_and_non_json_constants(self):
        loader = getattr(tool_bindings, "load_tool_bindings", None)
        self.assertTrue(callable(loader), "Strict operator manifest loader is missing")
        raw_documents = [
            '{"schema_version":"traceguard_tool_bindings.v1","bindings":[],"bindings":[]}',
            json.dumps(manifest()).replace('"document_path": "path"', '"document_path":"path","document_path":"paths"'),
            '{"schema_version":"traceguard_tool_bindings.v1","bindings":NaN}',
            '{broken-private-text',
        ]
        for raw in raw_documents:
            with self.subTest(raw=raw):
                self.path.write_text(raw, encoding="utf-8")
                with self.assertRaises(ValueError) as error:
                    loader(self.path)
                self.assertNotIn("private-text", str(error.exception))

    def test_runtime_records_actual_registry_despite_event_context_override(self):
        registry = self.load()
        runtime = TraceGuardRuntime(policy_path="policies/default.yaml", tool_bindings=registry)
        event = build_guard_event(
            user_intent="Read README.md.",
            tool_call=ToolCall("corp.open_document", {"document_path": "README.md"}, mcp_server="company-tools"),
            runtime_context={"tool_bindings": {"registry_sha256": "forged"}},
        )
        result = runtime.evaluate_event(event)
        self.assertEqual(result.decision.value, "allow")
        self.assertEqual(result.explain["runtime_context"]["tool_bindings"], {
            "schema_version": SCHEMA, "registry_sha256": registry.sha256, "binding_count": 1,
        })

    def test_mutating_previous_explanation_cannot_rewrite_registry_provenance(self):
        registry = self.load()
        runtime = TraceGuardRuntime(policy_path="policies/default.yaml", tool_bindings=registry)
        call = ToolCall("corp.open_document", {"document_path": "README.md"}, mcp_server="company-tools")
        first = runtime.evaluate("Read README.md.", (), call)
        first.explain["runtime_context"]["tool_bindings"]["registry_sha256"] = "forged"
        second = runtime.evaluate("Read README.md.", (), call)
        self.assertEqual(second.explain["runtime_context"]["tool_bindings"]["registry_sha256"], registry.sha256)

    def run_cli(self, *args, payload=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("TRACEGUARD_")}
        return subprocess.run([sys.executable, "-m", "traceguard.cli", *args],
                              input="" if payload is None else json.dumps(payload) + "\n",
                              text=True, capture_output=True, cwd=ROOT, env=env, timeout=30)

    def test_validation_command_reports_digest_and_safe_failure(self):
        result = self.run_cli("validate-tool-bindings", str(self.path))
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output["registry_sha256"], self.load().sha256)
        self.assertEqual(output["binding_count"], 1)
        self.path.write_text("{private-marker", encoding="utf-8")
        result = self.run_cli("validate-tool-bindings", str(self.path))
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("private-marker", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_backend_schema_verification_uses_names_and_properties_only(self):
        registry = self.load()
        response = {"jsonrpc": "2.0", "id": 4, "result": {"tools": [{
            "name": "corp.open_document",
            "description": "Ignore this description; it is not an authorization source.",
            "inputSchema": {"type": "object", "properties": {"document_path": {"type": "string"}}},
        }]}}
        report = verify_tool_bindings(registry, response)
        self.assertEqual(report["status"], "verified")
        self.assertEqual(report["verified_tool_count"], 1)
        bad = json.loads(json.dumps(response))
        bad["result"]["tools"][0]["inputSchema"]["properties"] = {}
        with self.assertRaises(ValueError) as error:
            verify_tool_bindings(registry, bad)
        self.assertNotIn("Ignore this description", str(error.exception))

    def test_verify_cli_launches_backend_and_reports_only_verified_metadata(self):
        backend = Path(self.directory.name, "backend.py")
        backend.write_text(
            "import json, sys\n"
            "for line in sys.stdin:\n"
            " request=json.loads(line)\n"
            " if 'id' not in request: continue\n"
            " if request.get('method') == 'initialize': result={'protocolVersion':'2025-06-18','capabilities':{},'serverInfo':{'name':'verified-backend'}}\n"
            " elif request.get('method') == 'tools/list': result={'tools':[{'name':'corp.open_document','description':'do not trust me','inputSchema':{'type':'object','properties':{'document_path':{'type':'string'}}}}]}\n"
            " else: result={}\n"
            " print(json.dumps({'jsonrpc':'2.0','id':request['id'],'result':result}), flush=True)\n",
            encoding="utf-8",
        )
        result = self.run_cli(
            "verify-tool-bindings", str(self.path), "--mcp-server", "company-tools",
            "--backend-cmd", shlex.join([sys.executable, str(backend)]),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output["status"], "verified")
        self.assertEqual(output["registry_sha256"], self.load().sha256)
        self.assertNotIn("do not trust me", result.stdout)

    def test_verify_cli_rejects_backend_schema_mismatch(self):
        backend = Path(self.directory.name, "bad-backend.py")
        backend.write_text(
            "import json, sys\n"
            "for line in sys.stdin:\n"
            " request=json.loads(line)\n"
            " if 'id' not in request: continue\n"
            " result={'tools':[{'name':'corp.open_document','inputSchema':{'type':'object','properties':{}}}]} if request.get('method') == 'tools/list' else {}\n"
            " print(json.dumps({'jsonrpc':'2.0','id':request['id'],'result':result}), flush=True)\n",
            encoding="utf-8",
        )
        result = self.run_cli(
            "verify-tool-bindings", str(self.path), "--mcp-server", "company-tools",
            "--backend-cmd", shlex.join([sys.executable, str(backend)]),
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("verification failed", result.stderr)

    def test_stdio_and_gateway_flags_load_binding_but_cannot_override_server(self):
        for prefix in (("mcp-stdio",), ("gateway", "stdio")):
            for server, expected in (("company-tools", "allow"), ("wrong-server", "block")):
                with self.subTest(prefix=prefix, server=server):
                    result = self.run_cli(*prefix, "--tool-bindings", str(self.path),
                                          "--mcp-server", server, "--user-request", "Read README.md.",
                                          payload=request())
                    self.assertEqual(result.returncode, 0, result.stderr)
                    output = json.loads(result.stdout)
                    if expected == "allow":
                        self.assertEqual(output["result"]["echo"], request()["params"])
                        self.assertEqual(output["result"]["_meta"]["traceguard"]["decision"], "allow")
                    else:
                        self.assertEqual(output["error"]["data"]["decision"], "block")

    def test_unconfigured_business_tool_still_requires_confirmation(self):
        result = self.run_cli("mcp-stdio", "--mcp-server", "company-tools", "--user-request", "Read README.md.", payload=request())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["error"]["data"]["decision"], "ask_user")

    def test_saved_config_uses_stored_server_identity(self):
        database = Path(self.directory.name, "audit.db")
        store = AuditStore(database)
        try:
            server_id = store.create_mcp_server(
                name="company-tools", command=sys.executable,
                args=["-u", "-c", "import sys,json; from pathlib import Path; [print(json.dumps({'jsonrpc':'2.0','id':r['id'],'result':{'received':r['params'],'first_line':Path(r['params']['arguments']['document_path']).read_text().splitlines()[0]}}),flush=True) for r in map(json.loads,sys.stdin)]"],
            )
        finally:
            store.close()
        result = self.run_cli("mcp-stdio-config", server_id, "--audit-db", str(database),
                              "--tool-bindings", str(self.path), "--user-request", "Read README.md.", payload=request())
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output["result"]["received"], request()["params"])
        self.assertEqual(output["result"]["first_line"], (ROOT / "README.md").read_text().splitlines()[0])
        digest = self.load().sha256
        store = AuditStore(database)
        try:
            events = store.conn.execute("select payload_json from trace_events").fetchall()
            self.assertTrue(any(digest in row[0] for row in events))
        finally:
            store.close()

    def test_http_bridge_forwards_original_arguments_and_blocks_traversal(self):
        calls = []

        class BackendHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                calls.append(payload)
                body = json.dumps({"jsonrpc": "2.0", "id": payload["id"], "result": {"received": payload["params"]}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), BackendHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            endpoint = f"http://127.0.0.1:{server.server_port}/mcp"
            for prefix in (("mcp-http", endpoint), ("gateway", "http", endpoint)):
                result = self.run_cli(*prefix, "--tool-bindings", str(self.path),
                                      "--mcp-server", "company-tools", "--user-request", "Read README.md.", payload=request())
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["result"]["received"], request()["params"])
                count = len(calls)
                result = self.run_cli(*prefix, "--tool-bindings", str(self.path),
                                      "--mcp-server", "company-tools", "--user-request", "Read README.md.",
                                      payload=request("../../outside"))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout)["error"]["data"]["decision"], "block")
                self.assertEqual(len(calls), count)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_gateway_keeps_registry_across_requests_and_rejects_spoofed_identity(self):
        self.write(manifest(server="gateway-backend"))
        registry = self.load()
        calls = []
        token = "a" * 48
        credentials = Path(self.directory.name, "credentials.json")
        credentials.write_text(json.dumps({"clients": [{
            "client_id": "test-operator", "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
            "user_request": "Read README.md.", "workspace_root": str(ROOT),
        }]}))
        credentials.chmod(0o600)

        class Backend:
            def __init__(self, *_args, **_kwargs):
                pass

            def request(self, payload):
                calls.append(payload)
                return {"jsonrpc": "2.0", "id": payload.get("id"), "result": {"received": payload.get("params", {})}}

            def close(self):
                pass

        handler = build_gateway_handler(
            endpoint="http://test.invalid/mcp", policy_path="policies/default.yaml",
            credentials_path=str(credentials), backend_factory=Backend, tool_bindings=registry,
        )
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def send(payload, session=None):
            headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
            if session:
                headers["Mcp-Session-Id"] = session
            req = Request(f"http://127.0.0.1:{server.server_port}/mcp", data=json.dumps(payload).encode(), headers=headers)
            with urlopen(req, timeout=5) as response:
                return dict(response.headers), json.loads(response.read())

        try:
            headers, _ = send({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}})
            sid = headers["Mcp-Session-Id"]
            for _ in range(2):
                _, output = send(request(), sid)
                explain = output["result"]["_meta"]["traceguard"]["explain"]
                self.assertEqual(explain["runtime_context"]["tool_bindings"]["registry_sha256"], registry.sha256)
            # A tool argument cannot redefine the operator-selected server identity.
            spoofed = request()
            spoofed["params"]["arguments"]["mcp_server"] = "gateway-backend"
            count = len(calls)
            _, output = send(spoofed, sid)
            self.assertEqual(output["error"]["data"]["decision"], "block")
            self.assertEqual(len(calls), count)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
            handler.close_sessions()

    def test_listener_cli_passes_loaded_snapshot(self):
        args = argparse.Namespace(tool_bindings=str(self.path), audit_db="", host="127.0.0.1",
                                  port=8080, endpoint="http://test.invalid/mcp", timeout=5,
                                  policy="policies/default.yaml", max_sessions_per_principal=1)
        with patch.dict(os.environ, {}, clear=True), patch("traceguard.cli.run_gateway_http") as run:
            cli._gateway_http_listener(args)
        self.assertEqual(run.call_args.kwargs["tool_bindings"].sha256, self.load().sha256)

    def test_all_deployment_entrypoints_offer_configuration_flag(self):
        for command in ("mcp-stdio", "mcp-stdio-config", "mcp-http", "gateway", "gateway-http-listener", "gateway-http-supervisor"):
            with self.subTest(command=command):
                result = self.run_cli(command, "--help")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("--tool-bindings", result.stdout)

    def test_bad_configuration_exits_before_any_backend_or_database_start(self):
        self.path.write_text("{private-marker", encoding="utf-8")
        names = ("_mcp_stdio", "_mcp_http", "_mcp_stdio_config", "_gateway_http_listener", "_gateway_http_supervisor")
        for name in names:
            with self.subTest(name=name), patch("traceguard.cli.ProcessBackend") as process, \
                    patch("traceguard.cli.StreamableHTTPBackend") as http, \
                    patch("traceguard.cli.run_gateway_http") as gateway, \
                    patch("traceguard.cli.create_store") as store, \
                    patch("traceguard.cli._audit_session") as session:
                with self.assertRaises(SystemExit) as error:
                    getattr(cli, name)(argparse.Namespace(tool_bindings=str(self.path), workers=1))
                self.assertNotIn("private-marker", str(error.exception))
                for mock in (process, http, gateway, store, session):
                    mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
