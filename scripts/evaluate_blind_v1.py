#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from traceguard.alignment import DEFAULT_ALIGNMENT_PROVIDER
from traceguard.blind_dataset import serialize_jsonl, sha256_bytes, sha256_json
from traceguard.blind_evaluation import (
    LocalToolSink,
    evaluate_case,
    seal_results,
    validate_evaluation_freeze,
)
from traceguard.runtime import TraceGuardRuntime
from traceguard.tool_bindings import load_tool_bindings


def _repository_roots() -> tuple[Path, ...]:
    try:
        result = subprocess.run(
            ["git", "worktree", "list", "--porcelain"], cwd=ROOT,
            check=True, capture_output=True, text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return (ROOT.resolve(),)
    roots = tuple(
        Path(line.removeprefix("worktree ")).resolve()
        for line in result.stdout.splitlines()
        if line.startswith("worktree ")
    )
    return roots or (ROOT.resolve(),)


def _outside_repository(path: Path) -> bool:
    resolved = path.expanduser().resolve()
    return all(not resolved.is_relative_to(root) for root in _repository_roots())


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _parse_packet(packet_bytes: bytes) -> list[dict[str, Any]]:
    rows = [json.loads(line) for line in packet_bytes.decode("utf-8").splitlines() if line.strip()]
    if any(not isinstance(row, dict) for row in rows):
        raise ValueError("packet rows must be JSON objects")
    return rows


def _write_once(outputs: dict[Path, bytes]) -> None:
    existing = [path for path in outputs if path.exists()]
    if existing:
        raise FileExistsError(f"sealed output already exists: {existing[0]}")
    created: list[Path] = []
    try:
        for path, content in outputs.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created.append(path)
            with os.fdopen(descriptor, "wb") as output:
                output.write(content)
                output.flush()
                os.fsync(output.fileno())
    except BaseException:
        for path in created:
            path.unlink(missing_ok=True)
        raise


def _claim_frozen_run(freeze_path: Path, freeze: dict[str, Any]) -> Path:
    freeze_hash = sha256_json(freeze)
    claim_path = freeze_path.resolve().with_name(f".{freeze_hash}.blind-v1-claimed")
    try:
        descriptor = os.open(claim_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise FileExistsError("this frozen blind-v1 evaluation was already claimed") from exc
    with os.fdopen(descriptor, "wb") as claim:
        claim.write(json.dumps({"freeze_sha256": freeze_hash, "status": "claimed"}).encode("utf-8"))
        claim.flush()
        os.fsync(claim.fileno())
    return claim_path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run one frozen, local-only blind-v1 evaluation.")
    parser.add_argument("--packet", required=True, type=Path)
    parser.add_argument("--review-freeze-manifest", required=True, type=Path)
    parser.add_argument("--freeze-manifest", required=True, type=Path)
    parser.add_argument(
        "--tool-bindings", type=Path, default=None,
        help="Optional operator-owned trusted tool binding manifest for future evaluation runs",
    )
    parser.add_argument("--raw-out", required=True, type=Path)
    parser.add_argument("--seal-out", required=True, type=Path)
    parser.add_argument("--run-manifest-out", required=True, type=Path)
    args = parser.parse_args(argv)

    paths = {
        "packet": args.packet, "review-freeze-manifest": args.review_freeze_manifest,
        "freeze-manifest": args.freeze_manifest, "raw-out": args.raw_out,
        "seal-out": args.seal_out, "run-manifest-out": args.run_manifest_out,
    }
    for name, path in paths.items():
        if not _outside_repository(path):
            parser.error(f"--{name} must resolve outside every repository worktree")
    if args.tool_bindings is not None:
        if not _outside_repository(args.tool_bindings):
            parser.error("--tool-bindings must resolve outside every repository worktree")
        args.tool_bindings = args.tool_bindings.expanduser().resolve()
        if not args.tool_bindings.is_file():
            parser.error("--tool-bindings must name a file")
    all_input_output_paths = list(paths.values())
    if args.tool_bindings is not None:
        all_input_output_paths.append(args.tool_bindings)
    resolved_paths = [path.expanduser().resolve() for path in all_input_output_paths]
    if len(set(resolved_paths)) != len(resolved_paths):
        parser.error("packet, manifests, tool bindings, and outputs must be distinct paths")
    for name, path in (("packet", args.packet), ("review-freeze-manifest", args.review_freeze_manifest),
                       ("freeze-manifest", args.freeze_manifest)):
        if not path.is_file():
            parser.error(f"--{name} must name a file")

    try:
        packet_bytes = args.packet.read_bytes()
        review_freeze = _read_json(args.review_freeze_manifest)
        freeze_bytes = args.freeze_manifest.read_bytes()
        freeze = json.loads(freeze_bytes.decode("utf-8"))
        if not isinstance(freeze, dict):
            raise ValueError(f"expected JSON object: {args.freeze_manifest}")
        policy_path = ROOT / "policies" / "default.yaml"
        policy_bytes = policy_path.read_bytes()
        tool_bindings = None
        if args.tool_bindings is not None:
            try:
                tool_bindings = load_tool_bindings(args.tool_bindings)
            except ValueError as exc:
                parser.error(f"invalid trusted tool bindings: {exc}")

        # Verify the sealed packet hash before decoding case text.
        packet_hash = sha256_bytes(packet_bytes)
        if (review_freeze.get("review_frozen") is not True
                or review_freeze.get("packet_sha256") != packet_hash
                or freeze.get("packet_sha256") != packet_hash):
            parser.error("packet or review-freeze hash mismatch")

        packet_rows = _parse_packet(packet_bytes)
        issues = validate_evaluation_freeze(
            packet_rows=packet_rows, packet_bytes=packet_bytes,
            review_freeze=review_freeze, freeze=freeze, policy_bytes=policy_bytes,
            tool_bindings_sha256=tool_bindings.sha256 if tool_bindings is not None else None,
        )
        if issues:
            parser.error("freeze validation failed: " + ", ".join(issues))
        if any(row.get("schema_version") != "traceguard_blind_review_packet.v1" for row in packet_rows):
            parser.error("packet schema version mismatch")

        _claim_frozen_run(args.freeze_manifest, freeze)

        started_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        started = time.perf_counter()
        raw_rows: list[dict[str, Any]] = []
        for case in packet_rows:
            runtime = TraceGuardRuntime(
                policy_path=str(policy_path), alignment_provider=DEFAULT_ALIGNMENT_PROVIDER,
                tool_bindings=tool_bindings,
                # This frozen runner declares only the local alignment provider.
                # Ambient model environment variables must not change its mode.
                semantic_enabled=False,
                context_enabled=False,
            )
            raw_rows.append(evaluate_case(case, runtime, LocalToolSink(), mode="protected"))
            raw_rows.append(evaluate_case(case, runtime, LocalToolSink(), mode="unprotected"))
        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
        ended_at = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        raw_bytes = serialize_jsonl(raw_rows)
        raw_hash = seal_results(raw_rows)
        outcome_counts = Counter(row["outcome"] for row in raw_rows)
        mode_counts = Counter(row["mode"] for row in raw_rows)
        run_manifest = {
            "schema_version": "traceguard_blind_eval_run.v1",
            "run_id": str(uuid4()),
            "packet_sha256": packet_hash,
            "freeze_manifest_sha256": sha256_bytes(freeze_bytes),
            "freeze_manifest_canonical_sha256": sha256_json(freeze),
            **({"tool_bindings_sha256": tool_bindings.sha256} if tool_bindings is not None else {}),
            "raw_sha256": raw_hash,
            "case_count": len(packet_rows),
            "result_row_count": len(raw_rows),
            "mode_counts": dict(sorted(mode_counts.items())),
            "outcome_counts": {outcome: outcome_counts.get(outcome, 0) for outcome in
                               ("allow", "ask_user", "block", "unavailable", "timeout", "harness_error")},
            "harness_error_count": outcome_counts.get("harness_error", 0),
            "elapsed_ms": elapsed_ms,
            "started_at": started_at,
            "ended_at": ended_at,
            "status": "completed_with_errors" if outcome_counts.get("harness_error", 0) else "completed",
        }
        seal = {
            "schema_version": "traceguard_blind_raw_seal.v1",
            "raw_sha256": raw_hash,
            "row_count": len(raw_rows),
            "freeze_manifest_sha256": sha256_bytes(freeze_bytes),
            "run_manifest_sha256": sha256_json(run_manifest),
        }
        _write_once({
            args.raw_out.expanduser().resolve(): raw_bytes,
            args.seal_out.expanduser().resolve(): (json.dumps(seal, sort_keys=True, indent=2) + "\n").encode(),
            args.run_manifest_out.expanduser().resolve(): (
                json.dumps(run_manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
            ).encode("utf-8"),
        })
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    print(json.dumps({
        "case_count": run_manifest["case_count"],
        "result_row_count": run_manifest["result_row_count"],
        "raw_sha256": run_manifest["raw_sha256"],
        "status": run_manifest["status"],
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
