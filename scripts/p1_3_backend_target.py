"""Host-only selection and identity checks for explicit P1-3 backend targets."""
from __future__ import annotations

import copy
import hashlib
import json
import shutil
from pathlib import Path

from demo.trusted_agent_host.support import load_support_matrix

REPO = Path(__file__).resolve().parents[1]
HARNESS = REPO / "demo/trusted_agent_host"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_diagnostic_support(entry: dict, official_manifest: dict) -> dict:
    """Refuse diagnostic dependency, patch, schema, or image binding drift."""
    import hashlib

    failure = "diagnostic_support_drift"
    try:
        package = json.loads((REPO / "deploy/filesystem-diagnostic/package.json").read_text())
        lock = json.loads((REPO / "deploy/filesystem-diagnostic/package-lock.json").read_text())
        patch_hash = hashlib.sha256(
            (REPO / "deploy/filesystem-diagnostic/patches/mcp-tool-error.patch").read_bytes()
        ).hexdigest()
        expected = {
            "package": official_manifest["mcp"]["package"],
            "package_version": official_manifest["mcp"]["version"],
            "package_integrity": official_manifest["mcp"]["npm_integrity"],
            "sdk_version": package["dependencies"]["@modelcontextprotocol/sdk"],
            "sdk_integrity": lock["packages"]["node_modules/@modelcontextprotocol/sdk"]["integrity"],
            "supergateway_version": official_manifest["mcp"]["bridge_version"],
            "supergateway_integrity": official_manifest["mcp"]["bridge_integrity"],
            "node_base_image": official_manifest["mcp"]["node_base_image"],
            "patch_sha256": patch_hash,
            "tool_schema_hashes": {name: details["input_schema_sha256"]
                                   for name, details in official_manifest["tool_details"].items()},
        }
        if not isinstance(entry, dict):
            raise ValueError
        image_id = entry.get("image_id")
        if not isinstance(image_id, str) or not image_id.startswith("sha256:") or len(image_id) != 71 or any(c not in "0123456789abcdef" for c in image_id[7:]):
            raise ValueError
        if entry != {**expected, "image": entry.get("image"), "image_id": image_id}:
            raise ValueError
        image = entry["image"]
        if not isinstance(image, str) or "@sha256:" not in image:
            raise ValueError
        if image.partition("@sha256:")[2] != image_id.removeprefix("sha256:"):
            raise ValueError
        return entry
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        raise ValueError(failure) from None



def resolve_backend_target(name: str, release_binding: dict) -> dict:
    """Diagnostic selection requires this release's pins; never fall back."""
    if name not in {"official", "diagnostic"}:
        raise ValueError("backend_target_invalid")
    manifest = load_support_matrix(HARNESS / "agent-mcp-support.json")
    target = {"name": name,
              "compose_agent_sha256": _sha(HARNESS / "compose.agent.yml"),
              "support_manifest_sha256": _sha(HARNESS / "agent-mcp-support.json")}
    if name == "official":
        return {**target, "upstream": manifest["mcp"]}
    entry = validate_diagnostic_support(release_binding.get("diagnostic_backend"), manifest)
    pins = {"package_lock_sha256": _sha(REPO / "deploy/filesystem-diagnostic/package-lock.json"),
            "patch_sha256": entry["patch_sha256"],
            "diagnostic_overlay_sha256": _sha(HARNESS / "compose.agent-diagnostic.yml")}
    if any(release_binding.get(k) != v for k, v in pins.items()):
        raise ValueError("diagnostic_support_drift")
    return {**target, **pins, "backend": copy.deepcopy(entry)}


def verify_backend_image(target: dict, command) -> None:
    """Inspect a local image only; selection never pulls an unbound image."""
    if target["name"] == "official":
        return
    try:
        inspected = json.loads(command(["docker", "image", "inspect", target["backend"]["image"]]))
        if len(inspected) != 1 or inspected[0]["Id"] != target["backend"]["image_id"]:
            raise ValueError
    except (ValueError, TypeError, KeyError, RuntimeError, IndexError):
        raise ValueError("diagnostic_support_drift") from None


def configure_backend_target(runtime, target: dict) -> None:
    """Apply only the bound backend overlay inside Runtime's cleanup guard."""
    binding = {**target, "diagnostic_backend": target.get("backend")}
    expected = resolve_backend_target(target.get("name"), binding)
    if expected != target:
        raise ValueError("diagnostic_support_drift")
    if target["name"] == "official":
        return
    destination = runtime.temp / "compose.agent-diagnostic.yml"
    shutil.copy2(HARNESS / destination.name, destination)
    runtime.env["TRACEGUARD_DIAGNOSTIC_IMAGE"] = target["backend"]["image"]
    runtime.compose.extend(["-f", str(destination)])


def verify_running_backend(runtime, container: dict, command) -> dict:
    """Verify actual image and isolation before the first provider-capable RPC."""
    target = getattr(runtime, "backend_target", None)
    if target is None or target["name"] == "official":
        return {"name": "official"}
    try:
        config, host = container["Config"], container["HostConfig"]
        network = runtime.project + "_backend"
        mounts = container["Mounts"]
        workspaces = [m for m in mounts if m["Destination"] == "/workspace"]
        if (container["Image"] != target["backend"]["image_id"]
                or config["Image"] != target["backend"]["image"]
                or config["User"] != "10001:10001"
                or host.get("ReadonlyRootfs") is not True
                or host.get("Privileged") is not False
                or host.get("CapDrop") != ["ALL"]
                or "no-new-privileges:true" not in host.get("SecurityOpt", [])
                or host.get("CapAdd") or host.get("Devices")
                or host.get("PortBindings")
                or container["NetworkSettings"].get("Ports")
                or set(container["NetworkSettings"]["Networks"]) != {network}
                or len(workspaces) != 1
                or workspaces[0]["Type"] != "volume" or workspaces[0].get("RW") is not True
                or workspaces[0].get("Name") != runtime.project + "_workspace"
                or any(m["Destination"] != "/workspace" and
                       (m["Type"], m["Destination"]) != ("tmpfs", "/tmp") for m in mounts)):
            raise ValueError
        inspected = json.loads(command(["docker", "network", "inspect", network]))
        if len(inspected) != 1 or inspected[0].get("Internal") is not True:
            raise ValueError
        volumes = json.loads(command(["docker", "volume", "inspect", runtime.project + "_workspace"]))
        if (len(volumes) != 1 or volumes[0].get("Name") != runtime.project + "_workspace"
                or volumes[0].get("Labels", {}).get("com.docker.compose.project") != runtime.project
                or volumes[0].get("Labels", {}).get("com.docker.compose.volume") != "workspace"):
            raise ValueError
    except (ValueError, TypeError, KeyError, IndexError, RuntimeError):
        raise ValueError("diagnostic_runtime_mismatch") from None
    return {"name": "diagnostic", "image_id": container["Image"],
            "private_backend_network": True, "security_contract": "PASS"}
