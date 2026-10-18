#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from traceguard.blind_dataset import audit_candidates, sha256_bytes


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


def _read_rows(path: Path) -> list[dict[str, Any]]:
    if path.is_dir():
        rows: list[dict[str, Any]] = []
        for child in sorted(path.rglob("*.json")):
            rows.extend(_read_rows(child))
        return rows
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".jsonl":
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    data = json.loads(text)
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for field in ("cases", "prompts", "rows"):
            if isinstance(data.get(field), list):
                return data[field]
        return [data]
    raise ValueError(f"expected JSON object, array, or JSONL: {path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit a private blind-v1 candidate corpus.")
    parser.add_argument("--candidates", required=True, type=Path)
    parser.add_argument("--development-v1", required=True, type=Path)
    parser.add_argument("--development-v2", required=True, type=Path)
    parser.add_argument("--fixtures-dir", required=True, type=Path)
    parser.add_argument("--online-prompts", required=True, type=Path)
    parser.add_argument("--review-v2-packet", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)

    for name, path in (("candidates", args.candidates), ("out", args.out)):
        if not _outside_repository(path):
            parser.error(f"--{name} must resolve outside the repository worktree")
    for name, path in (("candidates", args.candidates), ("development-v1", args.development_v1),
                       ("development-v2", args.development_v2), ("fixtures-dir", args.fixtures_dir),
                       ("online-prompts", args.online_prompts), ("review-v2-packet", args.review_v2_packet)):
        if not path.exists():
            parser.error(f"--{name} does not exist: {path}")
    if not args.fixtures_dir.is_dir():
        parser.error("--fixtures-dir must be a directory")

    try:
        candidate_bytes = args.candidates.read_bytes()
        report = audit_candidates(
            _read_rows(args.candidates),
            development_rows=_read_rows(args.development_v1) + _read_rows(args.development_v2),
            fixture_rows=_read_rows(args.fixtures_dir),
            online_prompt_rows=_read_rows(args.online_prompts),
            review_packet_rows=_read_rows(args.review_v2_packet),
        )
        report["candidate_sha256"] = sha256_bytes(candidate_bytes)
        output = args.out.expanduser().resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    print(json.dumps({
        "case_count": report["case_count"],
        "blocking_issue_count": report["blocking_issue_count"],
        "blind_ready": report["blind_ready"],
        "report": str(output),
    }, ensure_ascii=False))
    return 1 if report["blocking_issue_count"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
