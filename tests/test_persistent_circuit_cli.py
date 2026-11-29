import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from traceguard import cli
from traceguard.persistent_circuit import CircuitIdentity, PersistentCircuitStore
from traceguard.store import AuditStore
from traceguard.store_factory import StoreConfig


class PersistentCircuitCliTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.audit = self.root / "audit.sqlite3"
        self.state = self.root / "circuits"
        self.store = PersistentCircuitStore(self.audit, state_dir=self.state)

    def call_cli(self, *argv):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch("sys.argv", ["traceguard", *map(str, argv)]), patch.dict(os.environ, {"TRACEGUARD_CIRCUIT_DIR": str(self.state)}), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            cli.main()
        return stdout.getvalue(), stderr.getvalue()

    def marker(self, backend="mcp+stdio://server-a"):
        identity = CircuitIdentity.from_identities("sqlite://" + self.audit.resolve().as_posix(), backend)
        self.store.mark_open(identity, failure_category="audit_failed_after_backend_execution", trace_id="trace-safe")
        return identity, next(self.state.glob("*.json"))

    def test_inspect_prints_only_safe_marker_metadata(self):
        identity, _ = self.marker()
        out, _ = self.call_cli("mcp-circuit", "inspect", "--audit-db", self.audit,
                               "--backend-id", "mcp+stdio://server-a")
        data = json.loads(out)["marker"]
        self.assertEqual(data["marker_key"], json.loads(next(self.state.glob("*.json")).read_text())["marker_key"])
        self.assertEqual(data["database_sha256"], identity.database_fingerprint)
        self.assertEqual(data["backend_sha256"], identity.backend_fingerprint)
        self.assertEqual(data["failure_category"], "audit_failed_after_backend_execution")
        self.assertNotIn(str(self.audit), out)
        self.assertNotIn("command-secret", out)
        self.assertNotIn("query-secret", out)

    def test_clear_requires_exact_confirmation_and_removes_only_selected_marker(self):
        identity, marker = self.marker()
        marker_data = json.loads(marker.read_text())
        key = marker_data["marker_key"]
        generation = hashlib.sha256(marker.read_bytes()).hexdigest()
        with self.assertRaises(SystemExit):
            self.call_cli("mcp-circuit", "clear", "--audit-db", self.audit,
                          "--backend-id", "mcp+stdio://server-a")
        self.assertTrue(marker.exists())
        out, _ = self.call_cli("mcp-circuit", "clear", "--audit-db", self.audit,
                               "--backend-id", "mcp+stdio://server-a", "--confirm",
                               "clear:" + key[:12] + ":" + generation)
        self.assertIn(key[:12], out)
        self.assertFalse(marker.exists())
        self.assertEqual(list(self.state.glob("*.json")), [])

    def test_clear_rejects_wildcard_mismatch_symlink_and_malformed_marker(self):
        identity, marker = self.marker()
        for backend in ("*", "mcp+stdio://other", "bad identity"):
            with self.subTest(backend=backend):
                with self.assertRaises((SystemExit, ValueError, RuntimeError)):
                    self.call_cli("mcp-circuit", "clear", "--audit-db", self.audit,
                                  "--backend-id", backend, "--confirm", "anything")
                self.assertTrue(marker.exists())
        with self.assertRaises(SystemExit):
            self.call_cli("mcp-circuit", "clear", "--audit-db", self.audit,
                          "--backend-sha256", "0" * 64, "--confirm", "clear:anything")
        self.assertTrue(marker.exists())
        marker.unlink()
        marker.symlink_to(self.root / "target")
        with self.assertRaises((SystemExit, RuntimeError)):
            self.call_cli("mcp-circuit", "clear", "--audit-db", self.audit,
                          "--backend-id", "mcp+stdio://server-a", "--confirm", "anything")
        marker.unlink()
        marker.write_text("not json")
        with self.assertRaises((SystemExit, RuntimeError)):
            self.call_cli("mcp-circuit", "clear", "--audit-db", self.audit,
                          "--backend-id", "mcp+stdio://server-a", "--confirm", "anything")
        self.assertTrue(marker.exists())

    def test_launcher_wires_stable_stdio_and_http_identity_without_raw_secrets(self):
        captured = []
        class FakeProxy:
            def __init__(self, **kwargs):
                captured.append(kwargs)
            def serve(self, *_):
                pass
            def close(self):
                pass

        with patch.object(cli, "MCPStdioProxy", FakeProxy), patch.object(cli, "ProcessBackend"), patch.object(cli, "EchoBackend"):
            self.call_cli("mcp-stdio", "--audit-db", self.audit, "--mcp-server", "weather",
                          "--backend-cmd", "private-command --token command-secret")
        args = captured[-1]
        self.assertEqual(args["backend_identity"].split("://", 1)[0], "mcp+stdio")
        self.assertIn("weather", args["backend_identity"])
        self.assertNotIn("command-secret", args["backend_identity"])
        effective_env = os.environ.copy()
        effective_env["TRACEGUARD_CIRCUIT_DIR"] = str(self.state)
        descriptor = json.dumps({"argv": ["private-command", "--token", "command-secret"],
                                 "env": sorted(effective_env.items())}, sort_keys=True, separators=(",", ":"))
        self.assertTrue(args["backend_identity"].endswith("sha256=" + hashlib.sha256(descriptor.encode()).hexdigest()))
        captured.clear()
        with patch.object(cli, "MCPStdioProxy", FakeProxy), patch.object(cli, "StreamableHTTPBackend"):
            self.call_cli("mcp-http", "https://host.example/mcp?token=query-secret", "--audit-db", self.audit)
        backend_id = captured[-1]["backend_identity"]
        self.assertIn("https://", backend_id)
        self.assertNotIn("query-secret", backend_id)
        self.assertNotEqual(
            backend_id,
            cli._http_backend_identity("https://host.example/mcp?token=other-secret", "http-backend"),
        )

    def test_config_launcher_identity_binds_server_id_name_args_and_env_digest(self):
        db = AuditStore(self.audit)
        server_id = db.create_mcp_server(name="private-weather", command="private-command",
                                         args=["--key", "arg-secret"], env={"TOKEN": "env-secret"})
        db.close()
        captured = []
        class FakeProxy:
            def __init__(self, **kwargs): captured.append(kwargs)
            def serve(self, *_): pass
            def close(self): pass
        with patch.object(cli, "MCPStdioProxy", FakeProxy), patch.object(cli, "ProcessBackend"):
            self.call_cli("mcp-stdio-config", server_id, "--audit-db", self.audit)
        backend_id = captured[-1]["backend_identity"]
        self.assertIn(server_id, backend_id)
        self.assertIn("private-weather", backend_id)
        self.assertNotIn("arg-secret", backend_id)
        self.assertNotIn("env-secret", backend_id)
        effective_env = os.environ.copy()
        effective_env["TRACEGUARD_CIRCUIT_DIR"] = str(self.state)
        effective_env["TOKEN"] = "env-secret"
        descriptor = json.dumps({"argv": ["private-command", "--key", "arg-secret"],
                                 "env": sorted(effective_env.items())}, sort_keys=True, separators=(",", ":"))
        self.assertTrue(backend_id.endswith("sha256=" + hashlib.sha256(descriptor.encode()).hexdigest()))

    def test_stdio_identity_tracks_inherited_environment_changes(self):
        with patch.dict(os.environ, {"TRACEGUARD_IDENTITY_TEST": "first-secret"}):
            first = cli._stdio_backend_identity("server", "server", ["backend", "--key"], None)
        with patch.dict(os.environ, {"TRACEGUARD_IDENTITY_TEST": "second-secret"}):
            second = cli._stdio_backend_identity("server", "server", ["backend", "--key"], None)
        self.assertNotEqual(first, second)
        self.assertNotIn("first-secret", first)
        self.assertNotIn("second-secret", second)

    def test_launcher_list_inspect_clear_workflow_uses_only_safe_metadata(self):
        secret = "ambient-env-secret-value"

        class MarkerProxy:
            def __init__(self, **kwargs):
                self.kwargs = kwargs

            def serve(self, *_):
                identity = CircuitIdentity.from_identities(
                    self.kwargs["database_identity"], self.kwargs["backend_identity"],
                )
                self.kwargs["persistent_circuit_store"].mark_open(
                    identity, failure_category="timeout", trace_id="trace-safe",
                )

            def close(self):
                pass

        with patch.dict(os.environ, {"TRACEGUARD_TEST_SECRET": secret}), \
                patch.object(cli, "MCPStdioProxy", MarkerProxy), patch.object(cli, "ProcessBackend"):
            launcher_output, _ = self.call_cli(
                "mcp-stdio", "--audit-db", self.audit, "--mcp-server", "weather",
                "--backend-cmd", "private-command --token command-secret",
            )
            marker = next(self.state.glob("*.json"))
            marker_text = marker.read_text()
            self.assertNotIn(secret, marker_text)
            self.assertNotIn("command-secret", marker_text)
            list_output, _ = self.call_cli("mcp-circuit", "list", "--audit-db", self.audit)
            listed = json.loads(list_output)["markers"]
            self.assertEqual(len(listed), 1)
            backend_sha = listed[0]["backend_sha256"]
            inspect_output, _ = self.call_cli(
                "mcp-circuit", "inspect", "--audit-db", self.audit,
                "--backend-sha256", backend_sha,
            )
            inspected = json.loads(inspect_output)["marker"]
            confirmation = "clear:" + inspected["marker_key"][:12] + ":" + inspected["generation_sha256"]
            clear_output, _ = self.call_cli(
                "mcp-circuit", "clear", "--audit-db", self.audit,
                "--backend-sha256", backend_sha, "--confirm", confirmation,
            )
            self.assertFalse(marker.exists())
        self.assertNotIn(secret, launcher_output + list_output + inspect_output + clear_output)
        self.assertNotIn("command-secret", launcher_output + list_output + inspect_output + clear_output)


if __name__ == "__main__":
    unittest.main()
