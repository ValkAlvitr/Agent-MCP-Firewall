"""Bounded Worker handlers for maintenance operations."""

from __future__ import annotations

import hashlib
import json
from time import time
from typing import Callable


def build_retention_handler(*, delete_batch: Callable[[float, int], int], retention_seconds: float, batch_size: int = 500):
    if retention_seconds <= 0 or not 1 <= batch_size <= 10_000:
        raise ValueError("invalid_retention_config")

    def handle(job: dict) -> None:
        payload = dict(job.get("payload") or {})
        cutoff = float(payload.get("cutoff", time() - retention_seconds))
        deleted = delete_batch(cutoff, batch_size)
        if not isinstance(deleted, int) or deleted < 0 or deleted > batch_size:
            raise ValueError("invalid_retention_result")

    return handle


def build_evidence_handler(*, publish: Callable[[str, bytes, str], None]):
    def handle(job: dict) -> None:
        payload = dict(job.get("payload") or {})
        artifact_name = str(payload.get("artifact_name", ""))
        evidence = payload.get("evidence")
        if not artifact_name or not isinstance(evidence, dict) or "/" in artifact_name or "\\" in artifact_name:
            raise ValueError("invalid_evidence_job")
        content = json.dumps(evidence, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(content).hexdigest()
        publish(artifact_name, content, digest)

    return handle


def build_backup_handler(*, run_backup: Callable[[str], bytes], publish: Callable[[str, bytes, str], None], allowed_targets: set[str]):
    def handle(job: dict) -> None:
        payload = dict(job.get("payload") or {})
        target = str(payload.get("target", ""))
        artifact_name = str(payload.get("artifact_name", ""))
        if target not in allowed_targets or not artifact_name or "/" in artifact_name or "\\" in artifact_name:
            raise ValueError("invalid_backup_target")
        content = run_backup(target)
        if not isinstance(content, bytes) or not content:
            raise ValueError("invalid_backup_result")
        publish(artifact_name, content, hashlib.sha256(content).hexdigest())

    return handle
