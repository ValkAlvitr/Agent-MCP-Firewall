#!/usr/bin/env python3
"""Verify a nonsecret Phase 6 release approval archive."""

import hashlib
import json
import sys
from pathlib import Path


REQUIRED_FILES = {
    "README.md",
    "MANIFEST.json",
    "evidence/phase6-qualification-status.json",
    "evidence/gateway-capacity.json",
}
FORBIDDEN_NAMES = (".env", "password", "token", "secret", "privkey", ".db", ".sqlite")
REQUIRED_CAPACITY_CRITERIA = (
    "p95_lt_30ms",
    "p99_lt_75ms",
    "error_rate_lt_0_1pct",
    "sustains_target_rps",
)


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def load_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"invalid JSON: {path}: {error}") from error


def verify_archive(root):
    if not root.is_dir() or root.is_symlink():
        return ["archive root must be a non-link directory"]
    errors = []
    actual_files = set()
    for path in root.rglob("*"):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            errors.append(f"symlink not allowed: {relative}")
            continue
        if path.is_file():
            actual_files.add(relative)
            if any(marker in path.name.lower() for marker in FORBIDDEN_NAMES):
                errors.append(f"forbidden archive member: {relative}")
    if actual_files != REQUIRED_FILES:
        errors.append("archive members do not match the required set")
        return errors
    manifest = load_json(root / "MANIFEST.json")
    if not isinstance(manifest, dict) or not isinstance(manifest.get("evidence"), dict):
        return ["manifest must contain an evidence object"]
    evidence = manifest["evidence"]
    for name in ("phase6-qualification-status.json", "gateway-capacity.json"):
        metadata = evidence.get(name)
        if not isinstance(metadata, dict) or not isinstance(metadata.get("sha256"), str):
            errors.append(f"manifest evidence hash missing: {name}")
            continue
        observed = sha256_file(root / "evidence" / name)
        if observed != metadata["sha256"]:
            errors.append(f"sha256 mismatch: {name}")
    status = load_json(root / "evidence" / "phase6-qualification-status.json")
    if status.get("status") != "passed" or status.get("release_ready") is not True:
        errors.append("status evidence is not release-ready")
    capacity = load_json(root / "evidence" / "gateway-capacity.json")
    criteria = capacity.get("criteria")
    if not isinstance(criteria, dict) or any(
        criteria.get(name) is not True for name in REQUIRED_CAPACITY_CRITERIA
    ):
        errors.append("capacity evidence does not satisfy all criteria")
    return errors


def main(argv):
    if len(argv) != 2:
        print(f"usage: {argv[0]} ARCHIVE_DIRECTORY", file=sys.stderr)
        return 2
    try:
        errors = verify_archive(Path(argv[1]))
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
