#!/usr/bin/env python3
"""Create a nonsecret Phase 6 release approval archive from frozen reports."""

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path


STATUS_EVIDENCE_NAME = "phase6-qualification-status.json"
CAPACITY_EVIDENCE_NAME = "gateway-capacity.json"
REQUIRED_CAPACITY_CRITERIA = (
    "p95_lt_30ms",
    "p99_lt_75ms",
    "error_rate_lt_0_1pct",
    "sustains_target_rps",
)
SCOPE = (
    "This archive records qualification-host Phase 6 evidence only and is not "
    "deployment authority."
)


class ArchiveError(Exception):
    """An actionable archive creation error."""


def parse_arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--image-digest", required=True)
    parser.add_argument("--compose-sha256", required=True)
    parser.add_argument("--status-report", required=True, type=Path)
    parser.add_argument("--capacity-report", required=True, type=Path)
    parser.add_argument("--output", "--out", required=True, type=Path)
    return parser.parse_args()


def sha256_bytes(content):
    digest = hashlib.sha256()
    for offset in range(0, len(content), 1024 * 1024):
        digest.update(content[offset : offset + 1024 * 1024])
    return digest.hexdigest()


def read_frozen_report(path, description):
    try:
        content = path.read_bytes()
    except FileNotFoundError as error:
        raise ArchiveError(f"{description} does not exist: {path}") from error
    except OSError as error:
        raise ArchiveError(f"could not read {description}: {path}: {error}") from error
    try:
        report = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ArchiveError(f"{description} is not valid UTF-8 JSON: {path}") from error
    if not isinstance(report, dict):
        raise ArchiveError(f"{description} must contain a JSON object: {path}")
    return content, report


def validate_inputs(args):
    if not re.fullmatch(r"[0-9a-fA-F]{40}", args.source_commit):
        raise ArchiveError("source commit must be exactly 40 hexadecimal characters")
    if not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", args.image_digest):
        raise ArchiveError("image digest must be sha256: followed by 64 hexadecimal characters")
    if not re.fullmatch(r"[0-9a-fA-F]{64}", args.compose_sha256):
        raise ArchiveError("Compose SHA-256 must be exactly 64 hexadecimal characters")
    if args.output.exists():
        raise ArchiveError(f"output directory already exists: {args.output}")

    status_content, status_report = read_frozen_report(args.status_report, "status report")
    if status_report.get("status") != "passed" or status_report.get("release_ready") is not True:
        raise ArchiveError("status report must have status 'passed' and release_ready true")

    capacity_content, capacity_report = read_frozen_report(
        args.capacity_report, "capacity report"
    )
    criteria = capacity_report.get("criteria")
    if not isinstance(criteria, dict):
        raise ArchiveError("capacity report must contain a criteria object")
    missing = [name for name in REQUIRED_CAPACITY_CRITERIA if criteria.get(name) is not True]
    if missing:
        raise ArchiveError(
            "capacity report requires true criteria: " + ", ".join(missing)
        )
    return (
        (STATUS_EVIDENCE_NAME, args.status_report, status_content),
        (CAPACITY_EVIDENCE_NAME, args.capacity_report, capacity_content),
    )


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def create_archive(args):
    evidence_sources = validate_inputs(args)
    output = args.output
    evidence_directory = output / "evidence"
    try:
        evidence_directory.mkdir(parents=True)
        evidence_manifest = {}
        for archive_name, source_path, content in evidence_sources:
            copied_path = evidence_directory / archive_name
            copied_path.write_bytes(content)
            evidence_manifest[archive_name] = {
                "source_basename": source_path.name,
                "source_path": str(source_path),
                "sha256": sha256_bytes(content),
            }
        manifest = {
            "compose_sha256": args.compose_sha256,
            "evidence": evidence_manifest,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace(
                "+00:00", "Z"
            ),
            "image_digest": args.image_digest,
            "schema": "phase6-release-approval-archive/v1",
            "scope": SCOPE,
            "source_commit": args.source_commit,
        }
        write_json(output / "MANIFEST.json", manifest)
        (output / "README.md").write_text(
            "# Phase 6 Release Approval Archive\n\n"
            f"{SCOPE}\n\n"
            "Phase 6 qualification passed and the release is ready based on the "
            "included frozen evidence. Deployment still requires confirmation of the "
            "target environment, deployment window, and required approval.\n\n"
            "No secrets or personal contacts are included.\n",
            encoding="utf-8",
        )
    except OSError as error:
        raise ArchiveError(f"could not create archive at {output}: {error}") from error


def main():
    args = parse_arguments()
    try:
        create_archive(args)
    except ArchiveError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
