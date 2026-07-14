import tempfile
import unittest
from pathlib import Path

from traceguard.mcp_config import (
    build_protected_mcp_config,
    discover_mcp_client_configs,
    import_mcp_server_configs,
    install_protected_mcp_config,
    load_mcp_config_file,
    parse_mcp_config_document,
    protect_mcp_config_document,
    restore_mcp_config_backup,
)
from traceguard.store import AuditStore


class MCPConfigImportTests(unittest.TestCase):
    def test_parses_claude_desktop_style_mcp_servers(self) -> None:
        parsed = parse_mcp_config_document(
            {
                "mcpServers": {
                    "filesystem": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem", "."],
                        "env": {"ROOT": "."},
                    },
                    "remote": {
                        "url": "https://example.com/mcp",
                    },
                }
            },
            source="unit",
        )

        self.assertEqual(parsed["total_entries"], 2)
        self.assertEqual(len(parsed["servers"]), 2)
        self.assertEqual(parsed["servers"][0]["name"], "filesystem")
        self.assertEqual(parsed["servers"][0]["command"], "npx")
        self.assertEqual(parsed["servers"][0]["args"], ["-y", "@modelcontextprotocol/server-filesystem", "."])
        self.assertEqual(parsed["servers"][0]["env"], {"ROOT": "."})
        self.assertEqual(parsed["servers"][1]["name"], "remote")
        self.assertEqual(parsed["servers"][1]["transport"], "streamable_http")
        self.assertEqual(parsed["servers"][1]["command"], "https://example.com/mcp")
        self.assertEqual(parsed["warnings"], [])

    def test_parses_direct_command_line_config(self) -> None:
        parsed = parse_mcp_config_document(
            {"name": "mock", "command_line": "python demo/mock_mcp_server.py"},
            source="direct",
        )

        self.assertEqual(parsed["servers"][0]["name"], "mock")
        self.assertEqual(parsed["servers"][0]["command"], "python")
        self.assertEqual(parsed["servers"][0]["args"], ["demo/mock_mcp_server.py"])

    def test_loads_config_file_and_imports_without_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "mcp.json"
            config_path.write_text(
                """
                {
                  "mcpServers": {
                    "mock": {
                      "command": "python",
                      "args": ["demo/mock_mcp_server.py"]
                    }
                  }
                }
                """,
                encoding="utf-8",
            )
            parsed = parse_mcp_config_document(load_mcp_config_file(config_path), source=str(config_path))
            store = AuditStore(Path(tmpdir) / "audit.db")
            try:
                first = import_mcp_server_configs(store, parsed["servers"])
                second = import_mcp_server_configs(store, parsed["servers"])

                self.assertEqual(first["imported_count"], 1)
                self.assertEqual(first["skipped_count"], 0)
                self.assertEqual(second["imported_count"], 0)
                self.assertEqual(second["skipped_count"], 1)
                self.assertEqual(store.list_mcp_servers()[0]["name"], "mock")
            finally:
                store.close()

    def test_builds_protected_client_config(self) -> None:
        protected = build_protected_mcp_config(
            [
                {
                    "id": "server-1",
                    "name": "mock",
                    "command": "python",
                    "args": ["demo/mock_mcp_server.py"],
                }
            ],
            audit_db="data/traceguard.db",
            policy="policies/default.yaml",
            user_request="Read docs",
            python_command="python3",
        )

        entry = protected["mcpServers"]["mock"]
        self.assertEqual(entry["command"], "python3")
        self.assertEqual(entry["args"][:4], ["-m", "traceguard.cli", "mcp-stdio-config", "server-1"])
        self.assertIn("--audit-db", entry["args"])
        self.assertIn("data/traceguard.db", entry["args"])
        self.assertIn("Read docs", entry["args"])

    def test_protect_config_document_imports_and_outputs_proxy_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store = AuditStore(Path(tmpdir) / "audit.db")
            try:
                result = protect_mcp_config_document(
                    store,
                    {
                        "mcpServers": {
                            "mock": {
                                "command": "python",
                                "args": ["demo/mock_mcp_server.py"],
                            },
                            "remote": {
                                "url": "https://example.com/mcp",
                            },
                        }
                    },
                    source="unit",
                    audit_db=Path(tmpdir) / "audit.db",
                )

                self.assertEqual(result["imported_count"], 2)
                self.assertEqual(len(result["resolved"]), 2)
                self.assertIn("mock", result["protected_config"]["mcpServers"])
                self.assertIn("remote", result["protected_config"]["mcpServers"])
                generated = result["protected_config"]["mcpServers"]["mock"]
                self.assertEqual(generated["command"], "python")
                self.assertIn("mcp-stdio-config", generated["args"])
                remote = result["protected_config"]["mcpServers"]["remote"]
                self.assertEqual(remote["command"], "python")
                self.assertIn("mcp-http", remote["args"])
                self.assertIn("https://example.com/mcp", remote["args"])
                self.assertEqual(result["warnings"], [])
            finally:
                store.close()

    def test_discovers_client_config_candidates_under_home(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cursor_config = Path(tmpdir) / ".cursor" / "mcp.json"
            cursor_config.parent.mkdir(parents=True)
            cursor_config.write_text('{"mcpServers": {}}', encoding="utf-8")

            existing = discover_mcp_client_configs(home=tmpdir)
            all_candidates = discover_mcp_client_configs(home=tmpdir, include_missing=True)

            self.assertEqual(existing[0]["client"], "cursor")
            self.assertEqual(existing[0]["path"], str(cursor_config))
            self.assertTrue(existing[0]["exists"])
            self.assertGreater(len(all_candidates), len(existing))
            self.assertTrue(any(not item["exists"] for item in all_candidates))

    def test_installs_protected_config_with_backup_and_restores(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / ".cursor" / "mcp.json"
            config_path.parent.mkdir(parents=True)
            original = {
                "mcpServers": {
                    "mock": {
                        "command": "python",
                        "args": ["demo/mock_mcp_server.py"],
                    }
                }
            }
            config_path.write_text(json_text(original), encoding="utf-8")

            store = AuditStore(Path(tmpdir) / "audit.db")
            try:
                installed = install_protected_mcp_config(
                    store,
                    source_path=config_path,
                    audit_db=Path(tmpdir) / "audit.db",
                    user_request="Read docs",
                )
                protected = load_mcp_config_file(config_path)

                self.assertTrue(Path(installed["backup_path"]).exists())
                self.assertEqual(load_mcp_config_file(installed["backup_path"]), original)
                self.assertIn("mcp-stdio-config", protected["mcpServers"]["mock"]["args"])

                restored = restore_mcp_config_backup(config_path)
                self.assertEqual(restored["backup_path"], installed["backup_path"])
                self.assertEqual(load_mcp_config_file(config_path), original)
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()


def json_text(value: dict) -> str:
    import json

    return json.dumps(value, ensure_ascii=False, indent=2)
