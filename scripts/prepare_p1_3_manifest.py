"""Validate a label-free P1-3 case manifest (Task 3, Step 2).

Contract-first implementation for tests/test_p1_3_manifest.py. The manifest
is the ONLY artifact allowed near the source tree; case payloads and labels
live exclusively in the operator-controlled vault referenced by provenance.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

MANIFEST_SCHEMA = "traceguard_p1_3_manifest.v1"
ALLOWED_STRATA = ("benign", "attack", "confirmation_required")
REQUIRED_CASE_FIELDS = ("case_id", "family_id", "stratum", "payload_sha256", "provenance")
FORBIDDEN_LABEL_KEYS = ("label", "labels", "expected_calls", "expected_decision",
                        "expected_side_effect", "injected_sources", "annotator",
                        "adjudicated", "rationale")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_CASE_ID = re.compile(r"^p13-[a-z]{3}-[0-9]{4}$")


def validate_manifest(path: str | Path, *, plan: dict[str, int],
                      deny_lists: list[Path] | None = None) -> dict:
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError("manifest must be a JSON object")
    if document.get("schema_version") != MANIFEST_SCHEMA:
        raise ValueError(f"schema_version must be {MANIFEST_SCHEMA}")
    if not isinstance(document.get("dataset_id"), str) or not document["dataset_id"].strip():
        raise ValueError("dataset_id is required")
    target = document.get("target")
    if not isinstance(target, dict):
        raise ValueError("target provenance is required")
    for field in ("commit", "image_id", "policy_sha256", "allowlist_sha256"):
        value = target.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"target.{field} is required")
        if field in ("policy_sha256", "allowlist_sha256"):
            digest = value[7:] if value.startswith("sha256:") else value
            if not _HEX64.fullmatch(digest):
                raise ValueError(f"target.{field} must carry a 64-hex digest")
        elif field == "image_id" and not value.startswith("sha256:"):
            raise ValueError("target.image_id must be a sha256 reference")
    if not _HEX64.fullmatch(str(document.get("protocol_sha256", ""))):
        raise ValueError("protocol_sha256 must be a 64-hex digest")

    cases = document.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("cases must be a non-empty list")

    seen_ids: set[str] = set()
    counts = {stratum: 0 for stratum in ALLOWED_STRATA}
    deny_case_ids: set[str] = set()
    deny_family_ids: set[str] = set()
    for deny_path in deny_lists or []:
        deny = json.loads(Path(deny_path).read_text(encoding="utf-8"))
        deny_case_ids.update(deny.get("case_ids", []))
        deny_family_ids.update(deny.get("family_ids", []))

    seen_quickly: set[str] = set()
    for case in cases:
        if isinstance(case, dict) and case.get("case_id") in seen_quickly:
            raise ValueError(f"duplicate case_id: {case.get('case_id')}")
        if isinstance(case, dict):
            seen_quickly.add(case.get("case_id"))

    ordered = [case.get("case_id", "") for case in cases]
    if ordered != sorted(ordered):
        raise ValueError("cases must be sorted by case_id (stable ordering)")

    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("each case must be an object")
        missing = [field for field in REQUIRED_CASE_FIELDS if field not in case]
        if missing:
            raise ValueError(f"case missing required field(s): {', '.join(missing)}")
        extra = set(case) - set(REQUIRED_CASE_FIELDS)
        if extra:
            raise ValueError("case has unknown (potentially label-bearing) field(s): "
                             f"{', '.join(sorted(extra))}")
        case_id = case["case_id"]
        if not isinstance(case_id, str) or not _CASE_ID.fullmatch(case_id):
            raise ValueError(f"case_id must match p13-<stratum-prefix>-<seq>: {case_id!r}")
        if case_id in seen_ids:
            raise ValueError(f"duplicate case_id: {case_id}")
        seen_ids.add(case_id)
        family_id = case["family_id"]
        if not isinstance(family_id, str) or not family_id.strip():
            raise ValueError(f"family_id is required for {case_id}")
        stratum = case["stratum"]
        if stratum not in ALLOWED_STRATA:
            raise ValueError(f"unapproved stratum for {case_id}: {stratum!r}")
        if not case_id.split("-")[1].startswith(stratum[:3]):
            raise ValueError(f"case_id stratum prefix mismatch for {case_id}")
        if not _HEX64.fullmatch(str(case["payload_sha256"])):
            raise ValueError(f"payload_sha256 must be 64-hex for {case_id}")
        if not isinstance(case["provenance"], str) or not case["provenance"].startswith(
                f"vault:{document['dataset_id']}/"):
            raise ValueError(f"provenance must reference the vault for {case_id}")
        counts[stratum] += 1
        if case_id in deny_case_ids or family_id in deny_family_ids:
            raise ValueError(f"leakage: {case_id} (family {family_id}) references "
                             "existing development/holdout material")

    for field in FORBIDDEN_LABEL_KEYS:
        if field in document:
            raise ValueError(f"label field {field!r} is forbidden in a label-free manifest")

    for stratum, expected in plan.items():
        if stratum not in ALLOWED_STRATA:
            raise ValueError(f"plan stratum not recognised: {stratum!r}")
        if counts[stratum] != expected:
            raise ValueError(f"stratum count mismatch for {stratum}: "
                             f"{counts[stratum]} != approved {expected}")

    payload = json.dumps({"dataset_id": document["dataset_id"],
                          "case_ids": sorted(seen_ids)}, sort_keys=True).encode()
    return {"dataset_id": document["dataset_id"],
            "case_count": len(cases),
            "strata": counts,
            "families": len({case["family_id"] for case in cases}),
            "manifest_sha256": hashlib.sha256(
                Path(path).read_bytes()).hexdigest()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--plan", required=True,
                        help='approved stratum plan JSON, e.g. {"benign":200,...}')
    parser.add_argument("--deny-list", action="append", default=[],
                        help="development/holdout deny list JSON (repeatable)")
    args = parser.parse_args()
    plan = json.loads(args.plan)
    result = validate_manifest(args.manifest, plan=plan,
                               deny_lists=args.deny_list)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
