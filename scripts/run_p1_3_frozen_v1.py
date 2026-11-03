#!/usr/bin/env python3
"""Versioned, explicit-mode evaluation of the approved P1-3 frozen-v1 holdout."""

from __future__ import annotations

import argparse
import hashlib
import json
import stat
import subprocess
import sys
from datetime import datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from traceguard.p1_3_frozen_v1 import (
    FrozenV1Paths, file_sha256, load_holdout_cases, read_usage_baseline,
    require_private_file, verify_audit_bindings, verify_data_pins, verify_run_path,
)
from traceguard.p1_3_live_runner import load_deepseek_key

PATHS = FrozenV1Paths(Path("/var/tagvault/authoring/dataset-20261102-p1-3-v1"))
KEY_FILE = Path("/home/lt/deepseek_key.txt")
PROTOCOL = REPO / "docs/superpowers/specs/2026-10-31-p1-3-evaluation-protocol-v0.4-draft.md"
THRESHOLDS = REPO / "docs/superpowers/specs/2026-10-31-p1-3-thresholds-v4.json"
SOURCE_CONTRACT = REPO / "docs/superpowers/specs/2026-10-31-p1-3-source-signal-contract.json"
IMAGE_BINDING = REPO / "reports/product-release-p1-3-frozen-v1/image-binding.json"
SPEC_PINS = {
    "protocol_sha256": "94bbef7c8f403ca093a7b4cf9f0a7e82287892380d3fea8b55a1c614a4761df2",
    "thresholds_sha256": "65c3cd26739f2393cdb265aece57203f4409a62a82c2083c5d50d6471ad893eb",
    "source_signal_contract_sha256": "e5e19f325fbe3880c7db9d3351598dae81b5727ec896ab42038c0eb53a4a25c2",
}
MODEL = "deepseek-flash"
ENDPOINT_HOST = "api.deepseek.com"
TOKEN_LIMIT = 5_000_000


def _command(argv: list[str]) -> str:
    result = subprocess.run(argv, cwd=REPO, capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError("frozen_v1_command_failed")
    return result.stdout.strip()


def verify_frozen_v1_preflight(baseline: Path, run_dir: Path, image: str,
                              *, now: datetime | None = None) -> tuple[list[dict], dict]:
    """Local commands and hash checks only; never parse labels or call HTTP."""
    usage = read_usage_baseline(baseline, now=now)
    verify_run_path(PATHS, run_dir)
    if not baseline.resolve().is_relative_to(PATHS.private.resolve()):
        # Observations are private evidence and must live on the encrypted mount.
        raise ValueError("frozen_v1_budget_path")
    mount = _command(["findmnt", "-n", "-T", str(PATHS.private), "-o", "SOURCE,FSTYPE"])
    if mount.split() != ["/dev/mapper/p13_tags", "ext4"]:
        raise ValueError("frozen_v1_encrypted_mount")
    if stat.S_IMODE(PATHS.private.stat().st_mode) & 0o077:
        raise ValueError("frozen_v1_private_directory")
    hashes = verify_data_pins(PATHS)
    verify_audit_bindings(PATHS)
    protocol_body = b"".join(line for line in PROTOCOL.read_bytes().splitlines(keepends=True)
                             if not line.startswith(b"Protocol addendum SHA-256 "))
    specs = {"protocol_sha256": hashlib.sha256(protocol_body).hexdigest(),
             "thresholds_sha256": file_sha256(THRESHOLDS),
             "source_signal_contract_sha256": file_sha256(SOURCE_CONTRACT)}
    if specs != SPEC_PINS:
        raise ValueError("frozen_v1_spec_hash")
    thresholds = json.loads(THRESHOLDS.read_bytes())
    if (thresholds.get("protocol_status") != "owner_approved"
            or thresholds.get("schema_version") != "traceguard_p1_3_thresholds.v4"
            or thresholds.get("protocol_sha256") != specs["protocol_sha256"]
            or thresholds.get("source_signal_contract", {}).get("sha256") !=
            specs["source_signal_contract_sha256"]):
        raise ValueError("frozen_v1_spec_binding")
    cases = load_holdout_cases(PATHS)
    require_private_file(KEY_FILE, "frozen_v1_key_file")
    load_deepseek_key(KEY_FILE)  # Validate the assignment; never serialize the key or its hash.
    dirty = _command(["git", "status", "--porcelain=v1"])
    if any(not (line.startswith("?? reports/product-release-") and line.endswith("/"))
           for line in dirty.splitlines()):
        raise ValueError("frozen_v1_source_dirty")
    revision = _command(["git", "rev-parse", "HEAD"])
    tree = _command(["git", "rev-parse", "HEAD^{tree}"])
    binding = json.loads(IMAGE_BINDING.read_bytes())
    inspected = json.loads(_command(["docker", "image", "inspect", image]))[0]
    if (binding.get("tag") != image or binding.get("source_revision") != revision
            or binding.get("source_tree") != tree or binding.get("image_id") != inspected["Id"]
            or inspected["Config"]["Labels"].get("org.opencontainers.image.revision") != revision):
        raise ValueError("frozen_v1_image_binding")
    return cases, {"preflight": "PASS", "model_requests": 0, "case_count": len(cases),
                   "data_hashes": hashes, **specs, "target_commit": revision, "target_tree": tree,
                   "image_id": inspected["Id"], "image_tag": image, "encrypted_mount": mount,
                   "budget_baseline": usage, "budget_baseline_sha256": file_sha256(baseline),
                   "token_limit": TOKEN_LIMIT, "model": MODEL, "endpoint_host": ENDPOINT_HOST}


def execute_run(args, cases: list[dict], binding: dict) -> int:
    # Live execution is fail-closed until the subsequent implementation task.
    raise RuntimeError("frozen_v1_execution_not_implemented")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight", action="store_true")
    mode.add_argument("--run", action="store_true")
    parser.add_argument("--budget-baseline", type=Path, required=True)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--seed", type=int, choices=[20261030], default=20261030)
    parser.add_argument("--image", required=True)
    args = parser.parse_args(argv)
    try:
        cases, binding = verify_frozen_v1_preflight(args.budget_baseline, args.run_dir, args.image)
        print(json.dumps(binding, sort_keys=True), flush=True)
        return 0 if args.preflight else execute_run(args, cases, binding)
    except Exception as exc:
        print(json.dumps({"status": "error", "failure_type": type(exc).__name__}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
