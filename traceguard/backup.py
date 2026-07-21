"""Credential-free, content-addressed backup primitives."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from time import time
from uuid import uuid4


def create_backup(source: Path, destination_dir: Path, *, schema_version: str) -> dict[str, object]:
    if not source.is_file() or not destination_dir.is_dir():
        raise ValueError("invalid_backup_path")
    data = source.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    backup_name = f"backup-{uuid4().hex}.bin"
    target = destination_dir / backup_name
    temporary = destination_dir / f".{backup_name}.tmp"
    temporary.write_bytes(data)
    os.replace(temporary, target)
    manifest = {"schema_version": schema_version, "artifact": backup_name, "bytes": len(data), "sha256": digest, "created_at": round(time(), 3)}
    (destination_dir / f"{backup_name}.json").write_text(json.dumps(manifest, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def verify_backup(artifact: Path, manifest_path: Path, *, expected_schema_version: str) -> dict[str, object]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != expected_schema_version or manifest.get("artifact") != artifact.name:
        raise ValueError("backup_manifest_mismatch")
    data = artifact.read_bytes()
    if len(data) != manifest.get("bytes") or hashlib.sha256(data).hexdigest() != manifest.get("sha256"):
        raise ValueError("backup_integrity_failed")
    return manifest


def restore_backup(artifact: Path, manifest_path: Path, target: Path, *, expected_schema_version: str, rollback_dir: Path) -> Path | None:
    """Verify and atomically restore an artifact, retaining the old target."""
    verify_backup(artifact, manifest_path, expected_schema_version=expected_schema_version)
    if not rollback_dir.is_dir():
        raise ValueError("invalid_rollback_path")
    rollback = None
    if target.exists():
        rollback = rollback_dir / f"{target.name}.rollback"
        rollback.write_bytes(target.read_bytes())
    temporary = target.with_name(f".{target.name}.restore")
    temporary.write_bytes(artifact.read_bytes())
    os.replace(temporary, target)
    return rollback
