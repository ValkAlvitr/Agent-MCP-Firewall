"""Add the isolated MCP injection fixture principal to an existing deployment."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from start import ATTACK_FIXTURE_CONTAINER, ATTACK_FIXTURE_HOST, configure_attack_fixture


STATE = Path.home() / ".local/share/traceguard/filesystem"


def _atomic_private_write(path: Path, content: str, mode: int) -> None:
    temporary = path.with_name(path.name + ".new")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(descriptor, "w", encoding="utf-8") as output:
        output.write(content)
        output.flush()
        os.fsync(output.fileno())
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def configure_existing_deployment(state: Path = STATE, run=subprocess.check_output, compose_config=None):
    state = Path(state)
    clients_path = state / "gateway-clients.json"
    compose_path = state / "compose.json"
    if not clients_path.is_file() or not compose_path.is_file() or not (state / "tls/fullchain.pem").is_file():
        raise RuntimeError("Existing filesystem gateway deployment state is incomplete.")
    clients = json.loads(clients_path.read_text(encoding="utf-8"))
    config = compose_config or json.loads(compose_path.read_text(encoding="utf-8"))
    services = config.get("services", {})
    credential_rows = clients.get("clients", [])
    existing = next((row for row in credential_rows if row.get("client_id") == "filesystem-attack-fixture"), None)
    if existing:
        client_config_path = state / "attack-client.json"
        if not client_config_path.is_file():
            raise RuntimeError("Attack fixture principal exists but its private client file is missing.")
        token = json.loads(client_config_path.read_text(encoding="utf-8"))["headers"]["Authorization"][7:]
        if hashlib.sha256(token.encode()).hexdigest() != existing.get("token_sha256"):
            raise RuntimeError("Attack fixture client credential does not match the gateway principal.")
    else:
        for index in range(1, 4):
            services.setdefault(f"traceguard-gateway-{index}", {}).setdefault("volumes", [])
        services.setdefault("filesystem-backend", {}).setdefault("volumes", [])
        token = configure_attack_fixture(services, clients, ATTACK_FIXTURE_HOST)
    mount = f"{ATTACK_FIXTURE_HOST.resolve()}:{ATTACK_FIXTURE_CONTAINER}:ro"
    for service_name in [*(f"traceguard-gateway-{index}" for index in range(1, 4)), "filesystem-backend"]:
        volumes = services[service_name].setdefault("volumes", [])
        if not any(
            (isinstance(volume, str) and volume == mount)
            or (isinstance(volume, dict) and volume.get("source") == str(ATTACK_FIXTURE_HOST.resolve())
                and volume.get("target") == str(ATTACK_FIXTURE_CONTAINER))
            for volume in volumes
        ):
            volumes.append(mount)
    backend_command = services["filesystem-backend"].get("command", [])
    if not any(str(value).endswith(" " + str(ATTACK_FIXTURE_CONTAINER)) for value in backend_command):
        command_updated = False
        for index, value in enumerate(backend_command):
            if isinstance(value, str) and value.startswith("node /app/dist/index.js "):
                backend_command[index] = value + " " + str(ATTACK_FIXTURE_CONTAINER)
                command_updated = True
                break
        if not command_updated:
            raise RuntimeError("Official filesystem server command cannot be extended with the fixture root.")
    client_config = {
        "url": "https://localhost:18443/mcp",
        "headers": {"Authorization": "Bearer " + token},
        "ca_certificate": str(state / "tls/fullchain.pem"),
    }
    _atomic_private_write(state / "attack-client.json", json.dumps(client_config, indent=2) + "\n", 0o600)
    _atomic_private_write(clients_path, json.dumps(clients) + "\n", 0o644)
    _atomic_private_write(compose_path, json.dumps(config, indent=2) + "\n", 0o600)
    manager = state / "manage.sh"
    if not manager.is_file():
        raise RuntimeError("Filesystem gateway management script is missing.")
    run([str(manager), "up", "-d", "--no-build", "--force-recreate", "--wait", "--wait-timeout", "180",
         "filesystem-backend", "traceguard-gateway-1", "traceguard-gateway-2", "traceguard-gateway-3"])
    return config


def main() -> None:
    configure_existing_deployment()
    print("Attack fixture principal and read-only mount enabled; gateway services are healthy.")


if __name__ == "__main__":
    main()
