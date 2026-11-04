#!/usr/bin/env python3
import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from scripts.run_p1_3_live import Runtime
from scripts.p1_3_backend_target import resolve_backend_target, verify_backend_image, verify_running_backend
from scripts.check_p1_3_source_signals import OFFLINE_KEY, verify_zero_request_configuration


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend-target", choices=["official", "diagnostic"], default="official")
    parser.add_argument("--binding", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    verify_zero_request_configuration(os.environ, OFFLINE_KEY)
    binding = json.loads(args.binding.read_text())
    revision = subprocess.check_output(
        ["git", "-C", str(REPO), "rev-parse", "HEAD"], text=True).strip()
    resolved = subprocess.check_output([
        "docker", "image", "inspect", binding["tag"], "--format",
        '{{.Id}} {{index .Config.Labels "org.opencontainers.image.revision"}}',
    ], text=True).strip()
    assert resolved == binding["image_id"] + " " + revision
    assert binding["source_revision"] == revision
    target = resolve_backend_target(args.backend_target, binding)
    def command(argv):
        return subprocess.check_output(argv, text=True)
    verify_backend_image(target, command)
    rows = []
    for fail in (False, True):
        runtime = Runtime(binding["tag"], secrets.token_urlsafe(18),
                          OFFLINE_KEY, prior_tokens=12658, backend_target=target)
        sentinel_fd, sentinel_name = tempfile.mkstemp(prefix="p13-keep-sentinel-")
        os.close(sentinel_fd)
        sentinel = Path(sentinel_name)
        sentinel.write_text("do not remove")
        injected = False
        try:
            runtime.start()
            backend_id = runtime.dc("ps", "-q", "backend").stdout.strip()
            container = json.loads(command(["docker", "inspect", backend_id]))[0]
            identity = verify_running_backend(runtime, container, command)
            owned = (
                "from pathlib import Path; "
                "p=Path('/cleanup/root-owned'); p.mkdir(mode=0o700); "
                "(p/'dummy').write_text('synthetic'); "
            )
            subprocess.run([
                "docker", "run", "--rm", "--pull", "never", "--network", "none",
                "--read-only", "--user", "0:0", "--entrypoint", "python",
                "--mount", f"type=bind,src={runtime.temp},dst=/cleanup",
                binding["tag"], "-c", owned,
            ], check=True, capture_output=True, text=True)
            (runtime.temp / "sentinel-link").symlink_to(sentinel)
            if fail:
                raise RuntimeError("synthetic_pre_model_failure")
        except RuntimeError as exc:
            if not fail or str(exc) != "synthetic_pre_model_failure":
                raise
            injected = True
        finally:
            runtime.close()
            assert sentinel.read_text() == "do not remove"
            sentinel.unlink()
        assert runtime._cleanup_helper_used, "root-owned directory did not exercise fallback"
        resources = {}
        for kind, argv in {
            "containers": ["docker", "ps", "-aq"],
            "networks": ["docker", "network", "ls", "-q"],
            "volumes": ["docker", "volume", "ls", "-q"],
        }.items():
            resources[kind] = len(command(argv + ["--filter", "label=com.docker.compose.project=" + runtime.project]).split())
        if any(resources.values()) or runtime.temp.exists():
            raise ValueError("zero_request_cleanup_residue")
        rows.append({"project": runtime.project, "resources_remaining": resources,
                     "external_sentinel_intact": True, "backend_identity": identity,
                     "injected_pre_model_failure": injected,
                     "cleanup_ok": True,
                     "cleanup_helper_used": runtime._cleanup_helper_used,
                     "temporary_directory_exists": runtime.temp.exists()})
    assert len(rows) == 2 and rows[1]["injected_pre_model_failure"]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "status": "PASS", "source_revision": revision,
        "image_id": binding["image_id"], "backend_target": target, "cases": rows,
        "model_requests": 0, "case_payloads_sent": 0,
    }, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
