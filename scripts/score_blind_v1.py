#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from traceguard.blind_dataset import serialize_jsonl, sha256_bytes, sha256_json
from traceguard.blind_evaluation import score_sealed_results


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


def _read_jsonl_bytes(data: bytes, description: str) -> list[dict[str, Any]]:
    rows = [json.loads(line) for line in data.decode("utf-8").splitlines() if line.strip()]
    if any(not isinstance(row, dict) for row in rows):
        raise ValueError(f"{description} rows must be JSON objects")
    return rows


def _write_once(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(payload)
        output.flush()
        os.fsync(output.fileno())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score sealed blind-v1 results after raw integrity verification.")
    parser.add_argument("--raw", required=True, type=Path)
    parser.add_argument("--raw-sha256", required=True, type=Path)
    parser.add_argument("--freeze-manifest", required=True, type=Path)
    parser.add_argument("--run-manifest", required=True, type=Path)
    parser.add_argument("--gold-key", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)

    paths = {"raw": args.raw, "raw-sha256": args.raw_sha256,
             "freeze-manifest": args.freeze_manifest,
             "run-manifest": args.run_manifest,
             "gold-key": args.gold_key, "out": args.out}
    for name, path in paths.items():
        if not _outside_repository(path):
            parser.error(f"--{name} must resolve outside every repository worktree")
    resolved = [path.expanduser().resolve() for path in paths.values()]
    if len(set(resolved)) != len(resolved):
        parser.error("raw input, seal, gold key, and output must be distinct paths")
    for name, path in (("raw", args.raw), ("raw-sha256", args.raw_sha256),
                       ("freeze-manifest", args.freeze_manifest)):
        if not path.is_file():
            parser.error(f"--{name} must name a file")

    try:
        raw_bytes = args.raw.read_bytes()
        seal = json.loads(args.raw_sha256.read_text(encoding="utf-8"))
        actual_hash = sha256_bytes(raw_bytes)
        expected_hash = seal.get("raw_sha256") if isinstance(seal, dict) else None
        if not isinstance(expected_hash, str) or expected_hash != actual_hash:
            parser.error("raw result hash does not match the sealed digest")
        raw_rows = _read_jsonl_bytes(raw_bytes, "raw result")
        if seal.get("row_count") != len(raw_rows):
            parser.error("raw result row count does not match the seal")
        freeze = json.loads(args.freeze_manifest.read_text(encoding="utf-8"))
        expected_gold_hash = freeze.get("gold_key_sha256") if isinstance(freeze, dict) else None
        if (not isinstance(expected_gold_hash, str) or len(expected_gold_hash) != 64
                or any(character not in "0123456789abcdef" for character in expected_gold_hash.lower())):
            parser.error("freeze manifest has no valid gold-key digest")
        run_manifest = json.loads(args.run_manifest.read_text(encoding="utf-8"))
        expected_freeze_hash = run_manifest.get("freeze_manifest_sha256") if isinstance(run_manifest, dict) else None
        actual_freeze_hash = sha256_bytes(args.freeze_manifest.read_bytes())
        canonical_freeze_hash = sha256_json(freeze)
        if (not isinstance(expected_freeze_hash, str)
                or expected_freeze_hash != actual_freeze_hash
                or run_manifest.get("freeze_manifest_canonical_sha256") != canonical_freeze_hash
                or seal.get("freeze_manifest_sha256") != actual_freeze_hash
                or seal.get("run_manifest_sha256") != sha256_json(run_manifest)):
            parser.error("freeze manifest does not match the sealed evaluation run")
        expected_binding_hash = freeze.get("tool_bindings_sha256") if isinstance(freeze, dict) else None
        if expected_binding_hash is not None:
            if (not isinstance(expected_binding_hash, str) or len(expected_binding_hash) != 64
                    or any(character not in "0123456789abcdef" for character in expected_binding_hash.lower())
                    or run_manifest.get("tool_bindings_sha256") != expected_binding_hash):
                parser.error("tool binding digest does not match the frozen evaluation run")

        # The key is opened only after the raw bytes and row count are verified.
        if not args.gold_key.is_file():
            parser.error("--gold-key must name a file")
        gold_bytes = args.gold_key.read_bytes()
        actual_gold_hash = sha256_bytes(gold_bytes)
        if actual_gold_hash != expected_gold_hash:
            parser.error("gold key hash does not match the frozen digest")
        gold_rows = _read_jsonl_bytes(gold_bytes, "gold key")
        report = score_sealed_results(
            raw_rows, gold_rows, expected_hash, actual_hash, expected_gold_hash, actual_gold_hash,
        )
        report["freeze_hash_verified"] = True
        output = (json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
        _write_once(args.out.expanduser().resolve(), output)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))

    print(json.dumps({"score_valid": report["score_valid"],
                      "blind_claim_pass": report["blind_claim_pass"],
                      "blocking_issue_count": report["blocking_issue_count"]}, ensure_ascii=False))
    return 0 if report["score_valid"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
