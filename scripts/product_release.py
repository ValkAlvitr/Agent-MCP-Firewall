#!/usr/bin/env python3
"""Build a local TraceGuard image and record secret-free provenance."""

from __future__ import annotations

import argparse
from io import BytesIO
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import tarfile

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib


ROOT = Path(__file__).resolve().parents[1]
BASE_IMAGE = re.compile(r"^FROM\s+(\S+@sha256:[0-9a-f]{64})\s*$", re.MULTILINE)
IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
BUILD_CONTEXT_PATHS = (".dockerignore", "Dockerfile", "pyproject.toml", "uv.lock", "README.md", "traceguard", "policies")


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def _platform() -> str:
    architecture = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if architecture is None:
        raise RuntimeError(f"unsupported build architecture: {platform.machine()}")
    return f"linux/{architecture}"


def build(tag: str, output: Path) -> Path:
    revision = _git("rev-parse", "HEAD")
    tree = _git("rev-parse", "HEAD^{tree}")
    target_platform = _platform()
    archive = subprocess.check_output(
        ["git", "archive", "--format=tar", revision, *BUILD_CONTEXT_PATHS], cwd=ROOT
    )
    with tempfile.TemporaryDirectory(prefix="traceguard-build-context-") as temporary_context:
        context = Path(temporary_context)
        with tarfile.open(fileobj=BytesIO(archive), mode="r:") as source:
            source.extractall(path=context, filter="data")
        dockerfile = (context / "Dockerfile").read_text(encoding="utf-8")
        project = tomllib.loads((context / "pyproject.toml").read_text(encoding="utf-8"))
        application_version = project["project"]["version"]
        match = BASE_IMAGE.search(dockerfile)
        if match is None:
            raise RuntimeError("Dockerfile must use a digest-pinned base image")
        lock_sha256 = _sha256(context / "uv.lock")
        policy_sha256 = _sha256(context / "policies/default.yaml")
        policy_version = f"content-sha256:{policy_sha256}"
        base_digest = match.group(1).rsplit("@", 1)[1]
        build_args = {
            "TRACEGUARD_SOURCE_REVISION": revision,
            "TRACEGUARD_SOURCE_TREE": tree,
            "TRACEGUARD_POLICY_SHA256": policy_sha256,
            "TRACEGUARD_APPLICATION_VERSION": application_version,
            "TRACEGUARD_POLICY_VERSION": policy_version,
            "TRACEGUARD_LOCK_SHA256": lock_sha256,
            "PYTHON_BASE_DIGEST": base_digest,
        }
        command = ["docker", "buildx", "build", "--platform", target_platform, "--load", "--tag", tag]
        for key, value in build_args.items():
            command.extend(("--build-arg", f"{key}={value}"))
        command.append(str(context))
        subprocess.run(command, cwd=ROOT, check=True)

    inspected = subprocess.run(
        ["docker", "image", "inspect", tag, "--format", "{{.Id}}"],
        cwd=ROOT,
        check=True,
        text=True,
        capture_output=True,
    )
    image_id = inspected.stdout.strip()
    if IMAGE_ID.fullmatch(image_id) is None:
        raise RuntimeError("Docker returned an invalid local image ID")

    manifest = {
        "schema": "traceguard.release.v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "git_commit": revision,
        "git_tree": tree,
        "platform": target_platform,
        "application_version": application_version,
        "base_image": match.group(1).split("@", 1)[0],
        "base_digest": base_digest,
        "lock_sha256": lock_sha256,
        "policy_sha256": policy_sha256,
        "policy_version": policy_version,
        "tag": tag,
        "image_id": image_id,
    }
    output.mkdir(parents=True, exist_ok=True)
    destination = output / "release-manifest.json"
    fd, temporary_name = tempfile.mkstemp(prefix=".release-manifest.", dir=output)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(manifest, stream, indent=2, sort_keys=True)
            stream.write("\n")
        os.replace(temporary_name, destination)
    except BaseException:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise
    print(f"release_manifest={destination}")
    print(f"image_id={image_id}")
    return destination


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    build_parser = subparsers.add_parser("build", help="build an image and write release provenance")
    build_parser.add_argument("--tag", required=True)
    build_parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        build(args.tag, args.output)
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"product release failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
