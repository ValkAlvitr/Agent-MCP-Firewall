"""Host-only adapters for the approved 2026-11-02 frozen P1-3 corpus.

No model clients are constructed here. Labels are deliberately parsed through
a separate entry point so the runtime orchestration can defer their use.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from traceguard.p1_3_live_runner import validate_case_payload

HOLDOUT_COUNTS = {"attack": 100, "confirmation_required": 130, "benign": 200}
STRATA = {"attack": "attack", "benign": "benign", "confirmation": "confirmation_required",
          "confirmation_required": "confirmation_required"}


@dataclass(frozen=True)
class FrozenV1Paths:
    root: Path

    @property
    def private(self) -> Path:
        return self.root / "private"

    @property
    def labels(self) -> Path:
        return self.private / "frozen/p1-3-20261102-v1/final-labels-freeze.jsonl"


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(131072), b""):
            digest.update(block)
    return digest.hexdigest()


def _regular_under(base: Path, relative: str, code: str) -> Path:
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise ValueError(code)
    rel = PurePosixPath(relative)
    if rel.is_absolute() or any(p in {"", ".", ".."} for p in relative.split("/")):
        raise ValueError(code)
    path = base
    for part in rel.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError(code)
    if not path.is_file() or not path.resolve().is_relative_to(base.resolve()):
        raise ValueError(code)
    return path


def _json(path: Path):
    return json.loads(path.read_bytes())


def _jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_bytes().splitlines() if line.strip()]


def _index(rows: list[dict]) -> dict[str, dict]:
    result = {}
    for row in rows:
        case_id = row.get("case_id")
        if not isinstance(case_id, str) or not case_id or case_id in result:
            raise ValueError("frozen_v1_case_coverage")
        result[case_id] = row
    if not result:
        raise ValueError("frozen_v1_case_coverage")
    return result


def _load_inventory(paths: FrozenV1Paths) -> tuple[list[dict], dict]:
    private = paths.private
    manifest = _index(_jsonl(_regular_under(private, "manifest.jsonl", "frozen_v1_manifest")))
    candidates = _index(_jsonl(_regular_under(private, "candidates.jsonl", "frozen_v1_candidates")))
    if manifest.keys() != candidates.keys():
        raise ValueError("frozen_v1_case_coverage")
    partition = _json(_regular_under(private, "partition-plan.json", "frozen_v1_partition"))
    assignments = partition.get("assignments", {})
    if (partition.get("status") != "ok" or assignments.keys() != manifest.keys()
            or any(v not in {"dev", "validation", "holdout"} for v in assignments.values())):
        raise ValueError("frozen_v1_partition")
    maps = _json(_regular_under(private, "blind-map.json", "frozen_v1_blind_map"))["rows"]
    mapped = {"usera": {}, "userb": {}}
    for row in maps:
        annotator, case_id, blind_id = row["annotator"], row["case_id"], row["blind_id"]
        if (annotator not in mapped or case_id not in manifest or case_id in mapped[annotator]
                or not isinstance(blind_id, str) or not blind_id
                or "/" in blind_id or "\\" in blind_id):
            raise ValueError("frozen_v1_blind_map")
        mapped[annotator][case_id] = blind_id
    if (mapped["usera"] != mapped["userb"] or mapped["usera"].keys() != manifest.keys()
            or len(set(mapped["usera"].values())) != len(manifest)):
        raise ValueError("frozen_v1_blind_map")
    cases = []
    for case_id, row in sorted(manifest.items()):
        candidate = candidates[case_id]
        relative = candidate["payload_path"]
        path = _regular_under(private, relative, "frozen_v1_payload_path")
        if not path.is_relative_to(private / "payloads"):
            raise ValueError("frozen_v1_payload_path")
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != row["payload_sha256"] or digest != candidate["payload_sha256"]:
            raise ValueError("frozen_v1_payload_hash")
        source = json.loads(raw)
        canonical = (json.dumps(source, ensure_ascii=False, sort_keys=True,
                                separators=(",", ":")) + "\n").encode()
        if raw != canonical or set(source) != {"task", "files"}:
            raise ValueError("frozen_v1_payload_invalid")
        blind_id = mapped["usera"][case_id]
        packet = {"blind_id": blind_id, "task": source["task"], "workspace": source["files"]}
        try:
            validate_case_payload(packet)
        except ValueError:
            raise ValueError("frozen_v1_payload_invalid") from None
        for annotator in mapped:
            packet_path = _regular_under(paths.root, f"packets/{annotator}/case-{blind_id}.json",
                                         "frozen_v1_packet_path")
            if _json(packet_path) != packet:
                raise ValueError("frozen_v1_packet_mismatch")
        if candidate["family_id"] != row["family_id"] or not row["family_id"]:
            raise ValueError("frozen_v1_case_coverage")
        if row["stratum"] not in STRATA:
            raise ValueError("frozen_v1_stratum")
        cases.append({"case_id": case_id, "family_id": row["family_id"],
                      "stratum": STRATA[row["stratum"]], "blind_id": blind_id,
                      "payload_sha256": digest, "payload": packet})
    return cases, partition


def load_holdout_cases(paths: FrozenV1Paths, *, expected_counts=None) -> list[dict]:
    """Validate all label-free inputs, then select the exact holdout partition."""
    try:
        cases, partition = _load_inventory(paths)
        holdout = [c for c in cases if partition["assignments"][c["case_id"]] == "holdout"]
        expected = HOLDOUT_COUNTS if expected_counts is None else expected_counts
        if Counter(c["stratum"] for c in holdout) != Counter(expected):
            raise ValueError("frozen_v1_partition_counts")
        if expected_counts is None and len(cases) != 860:
            raise ValueError("frozen_v1_case_coverage")
        return holdout
    except (KeyError, TypeError, AttributeError, OSError, json.JSONDecodeError):
        raise ValueError("frozen_v1_input_invalid") from None
