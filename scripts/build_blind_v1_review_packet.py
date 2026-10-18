#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from traceguard.blind_dataset import build_review_artifacts, serialize_jsonl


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


def _read_candidates(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _write_outputs(outputs: dict[Path, bytes], *, new_run: bool) -> None:
    for path in outputs:
        path.parent.mkdir(parents=True, exist_ok=True)
    existing = [path for path in outputs if path.exists()]
    if existing and not new_run:
        raise FileExistsError(f"output already exists: {existing[0]}")

    if new_run:
        staged: list[tuple[Path, Path]] = []
        try:
            for target, content in outputs.items():
                handle = tempfile.NamedTemporaryFile(prefix=f".{target.name}.", dir=target.parent, delete=False)
                temporary = Path(handle.name)
                try:
                    os.fchmod(handle.fileno(), 0o600)
                    handle.write(content)
                    handle.flush()
                    os.fsync(handle.fileno())
                finally:
                    handle.close()
                staged.append((temporary, target))
            for temporary, target in staged:
                os.replace(temporary, target)
        finally:
            for temporary, _ in staged:
                temporary.unlink(missing_ok=True)
        return

    created: list[Path] = []
    try:
        for path, content in outputs.items():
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
    parser = argparse.ArgumentParser(description="Build the private blind-v1 reviewer packet and answer key.")
    parser.add_argument("--candidates", required=True, type=Path)
    parser.add_argument("--packet-out", required=True, type=Path)
    parser.add_argument("--worksheet-out", required=True, type=Path)
    parser.add_argument("--key-out", required=True, type=Path)
    parser.add_argument("--manifest-out", required=True, type=Path)
    parser.add_argument("--new-run", action="store_true", help="replace an existing complete artifact set")
    args = parser.parse_args(argv)

    paths = {
        "candidates": args.candidates,
        "packet-out": args.packet_out,
        "worksheet-out": args.worksheet_out,
        "key-out": args.key_out,
        "manifest-out": args.manifest_out,
    }
    for name, path in paths.items():
        if not _outside_repository(path):
            parser.error(f"--{name} must resolve outside every repository worktree")
    output_paths = [path.expanduser().resolve() for name, path in paths.items() if name != "candidates"]
    candidate_path = args.candidates.expanduser().resolve()
    if len(set(output_paths + [candidate_path])) != len(output_paths) + 1:
        parser.error("candidate and output paths must be distinct")
    if not args.candidates.is_file():
        parser.error("--candidates must name a JSONL file")

    try:
        packet, worksheet, key, manifest = build_review_artifacts(_read_candidates(args.candidates))
        outputs = {
            args.packet_out.expanduser().resolve(): serialize_jsonl(packet),
            args.worksheet_out.expanduser().resolve(): serialize_jsonl(worksheet),
            args.key_out.expanduser().resolve(): serialize_jsonl(key),
            args.manifest_out.expanduser().resolve(): (json.dumps(
                manifest, ensure_ascii=False, sort_keys=True, indent=2,
            ) + "\n").encode("utf-8"),
        }
        _write_outputs(outputs, new_run=args.new_run)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    print(json.dumps({"row_count": manifest["row_count"], "status": manifest["status"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
