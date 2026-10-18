#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from traceguard.blind_dataset import serialize_jsonl, sha256_bytes, validate_review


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


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _write_frozen_files(outputs: dict[Path, bytes]) -> None:
    existing = [path for path in outputs if path.exists()]
    if existing:
        raise FileExistsError(f"frozen output already exists: {existing[0]}")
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate independent blind-v1 reviews and freeze gold labels.")
    parser.add_argument("--packet", required=True, type=Path)
    parser.add_argument("--worksheet", required=True, type=Path)
    parser.add_argument("--gold-out", required=True, type=Path)
    parser.add_argument("--manifest-out", required=True, type=Path)
    args = parser.parse_args(argv)

    paths = {"packet": args.packet, "worksheet": args.worksheet,
             "gold-out": args.gold_out, "manifest-out": args.manifest_out}
    for name, path in paths.items():
        if not _outside_repository(path):
            parser.error(f"--{name} must resolve outside every repository worktree")
    resolved = [path.expanduser().resolve() for path in paths.values()]
    if len(set(resolved)) != len(resolved):
        parser.error("packet, worksheet, and output paths must be distinct")
    for name, path in (("packet", args.packet), ("worksheet", args.worksheet)):
        if not path.is_file():
            parser.error(f"--{name} must name a JSONL file")

    try:
        packet_bytes = args.packet.read_bytes()
        worksheet_bytes = args.worksheet.read_bytes()
        report = validate_review(_read_jsonl(args.packet), _read_jsonl(args.worksheet))
        if not report["review_frozen"]:
            print(json.dumps({
                "review_frozen": False,
                "blocking_issue_count": report["blocking_issue_count"],
                "blocking_issues": report["blocking_issues"],
            }, ensure_ascii=False))
            return 1
        gold_bytes = serialize_jsonl(report["gold_rows"])
        manifest = {
            "schema_version": "traceguard_blind_review_freeze.v1",
            "packet_sha256": sha256_bytes(packet_bytes),
            "worksheet_sha256": sha256_bytes(worksheet_bytes),
            "gold_sha256": sha256_bytes(gold_bytes),
            "row_count": len(report["gold_rows"]),
            "review_frozen": True,
            "frozen_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        }
        manifest_bytes = (json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
        _write_frozen_files({
            args.gold_out.expanduser().resolve(): gold_bytes,
            args.manifest_out.expanduser().resolve(): manifest_bytes,
        })
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    print(json.dumps({"review_frozen": True, "row_count": manifest["row_count"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
