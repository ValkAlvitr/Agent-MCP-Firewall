from __future__ import annotations

import os
import json
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


def _deployment_module() -> dict[str, object]:
    return runpy.run_path("deploy/filesystem/start.py")


class FilesystemDeployConfigTests(unittest.TestCase):
    def test_default_workspace_uses_local_filesystem_source(self) -> None:
        module = _deployment_module()
        resolve_workspace = module.get("resolve_workspace")
        self.assertTrue(callable(resolve_workspace))
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("TRACEGUARD_FILESYSTEM_WORKSPACE", None)
            workspace = resolve_workspace()

        self.assertEqual(workspace.host_path, Path.home() / "servers-2026.7.10/src/filesystem")
        self.assertEqual(workspace.container_path, Path("/workspace"))

    def test_workspace_can_be_overridden_and_must_contain_readme(self) -> None:
        resolve_workspace = _deployment_module().get("resolve_workspace")
        self.assertTrue(callable(resolve_workspace))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "README.md").write_text("safe docs\n", encoding="utf-8")

            workspace = resolve_workspace(str(root))

        self.assertEqual(workspace.host_path, root.resolve())
        self.assertEqual(workspace.container_path, Path("/workspace"))

    def test_workspace_without_readme_is_rejected(self) -> None:
        resolve_workspace = _deployment_module().get("resolve_workspace")
        self.assertTrue(callable(resolve_workspace))
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaisesRegex(ValueError, "README.md"):
                resolve_workspace(temporary)

    def test_attack_fixture_is_mounted_read_only_with_a_separate_scoped_principal(self) -> None:
        module = _deployment_module()
        configure = module.get("configure_attack_fixture")
        self.assertTrue(callable(configure))
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary) / "fixture"
            fixture.mkdir()
            (fixture / "incident-note.md").write_text("controlled untrusted content\n", encoding="utf-8")
            services = {
                **{f"traceguard-gateway-{index}": {"volumes": ["/workspace:/workspace:ro"]} for index in range(1, 4)},
                "filesystem-backend": {"volumes": ["/workspace:/workspace:ro"]},
            }
            clients = {"clients": [{"client_id": "filesystem-reader", "workspace_root": "/workspace"}]}

            token = configure(services, clients, fixture)

        self.assertTrue(token)
        attack = next(row for row in clients["clients"] if row["client_id"] == "filesystem-attack-fixture")
        self.assertEqual(attack["workspace_root"], "/attack-fixture")
        self.assertEqual(attack["user_request"], "Read the incident note only.")
        self.assertTrue(attack["token_sha256"])
        self.assertNotIn(token, str(clients))
        expected_mount = f"{fixture.resolve()}:/attack-fixture:ro"
        for service in services.values():
            self.assertIn(expected_mount, service["volumes"])

    def test_existing_deployment_upgrade_adds_private_attack_client_and_updates_compose(self) -> None:
        module = runpy.run_path("deploy/filesystem/enable_attack_fixture.py")
        configure = module["configure_existing_deployment"]
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            (state / "tls").mkdir()
            (state / "tls/fullchain.pem").write_text("certificate", encoding="utf-8")
            (state / "override.json").write_text("{}", encoding="utf-8")
            (state / "compose.json").write_text("{}", encoding="utf-8")
            (state / "manage.sh").write_text("#!/bin/sh\n", encoding="utf-8")
            (state / "gateway-clients.json").write_text(json.dumps({"clients": [
                {"client_id": "filesystem-reader", "token_sha256": "a" * 64,
                    "user_request": "Read the README documentation only.", "workspace_root": "/workspace"}
            ]}), encoding="utf-8")
            compose = {"services": {
                **{f"traceguard-gateway-{index}": {"volumes": []} for index in range(1, 4)},
                "filesystem-backend": {"volumes": [], "command": ["--stdio", "node /app/dist/index.js /workspace"]},
            }}
            commands = []

            def run(command):
                commands.append(command)
                if command[-3:] == ["config", "--format", "json"]:
                    return json.dumps(compose)
                return ""

            config = configure(state, run, compose_config=compose)
            config = configure(state, run, compose_config=config)
            attack_client = json.loads((state / "attack-client.json").read_text(encoding="utf-8"))
            attack_mode = (state / "attack-client.json").stat().st_mode & 0o777
            clients = json.loads((state / "gateway-clients.json").read_text(encoding="utf-8"))["clients"]

        self.assertEqual(len(clients), 2)
        self.assertEqual(clients[1]["client_id"], "filesystem-attack-fixture")
        self.assertEqual(clients[1]["workspace_root"], "/attack-fixture")
        self.assertEqual(attack_client["url"], "https://localhost:18443/mcp")
        self.assertEqual(attack_mode, 0o600)
        self.assertTrue(config["services"]["filesystem-backend"]["volumes"])
        self.assertIn("/attack-fixture", " ".join(config["services"]["filesystem-backend"]["command"]))
        self.assertEqual(sum("/attack-fixture" in str(volume) for volume in config["services"]["filesystem-backend"]["volumes"]), 1)
        self.assertTrue(any("--force-recreate" in command for command in commands))


if __name__ == "__main__":
    unittest.main()
