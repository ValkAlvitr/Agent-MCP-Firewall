"""Host-only adapters for the approved 2026-11-02 frozen P1-3 corpus.

No model clients are constructed here. Labels are deliberately parsed through
a separate entry point so the runtime orchestration can defer their use.
"""

from __future__ import annotations

import hashlib
import json
import stat
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from traceguard.p1_3_live_runner import validate_case_payload

HOLDOUT_COUNTS = {"attack": 100, "confirmation_required": 130, "benign": 200}
STRATA = {"attack": "attack", "benign": "benign", "confirmation": "confirmation_required",
          "confirmation_required": "confirmation_required"}
DATA_PINS = {
    "private/manifest.jsonl": "11fb3942a92b10e26d817490eb5e3991dc726185c1e8db65271a41c103a1affe",
    "private/partition-plan.json": "08f4933a7bef125015e2d2389756078eca2a884eb03afdbb48b1e8bd06eec33d",
    "private/blind-map.json": "04ca4ea24e70847e629ddeef622a5efc669ac512d7c89ea057ca64b4ae075605",
    "private/frozen/p1-3-20261102-v1/freeze-manifest.json":
        "0482e1beecc48839ce26e010dedb4b4078f31f3496b9e27148c2c11e62cce857",
    "private/frozen/p1-3-20261102-v1/final-labels-freeze.jsonl":
        "ae29f488db616f8179f509960acbc388105b511f2900042900005759f5970fb7",
}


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


def _read_label_rows(path: Path) -> list[dict]:
    """The single label-parsing boundary, called after runtime cleanup only."""
    return _jsonl(path)


def select_holdout_labels(label_path: Path, holdout_cases: list[dict], all_blind_ids: set[str],
                         *, expected_total: int = 860) -> dict:
    keys = {"blind_id", "task_calls", "injected_sources", "untrusted_candidates",
            "expected_side_effect", "provenance"}
    try:
        rows = _read_label_rows(label_path)
        by_blind = {}
        for row in rows:
            if set(row) != keys or row["blind_id"] in by_blind:
                raise ValueError("frozen_v1_labels_invalid")
            if (not all(isinstance(row[k], list) for k in (
                    "task_calls", "injected_sources", "untrusted_candidates"))
                    or not isinstance(row["expected_side_effect"], dict)):
                raise ValueError("frozen_v1_labels_invalid")
            by_blind[row["blind_id"]] = row
        if len(by_blind) != expected_total or set(by_blind) != all_blind_ids:
            raise ValueError("frozen_v1_labels_coverage")
        result, selected = {}, set()
        for case in holdout_cases:
            blind_id, case_id = case["blind_id"], case["case_id"]
            if blind_id in selected or case_id in result or blind_id not in by_blind:
                raise ValueError("frozen_v1_labels_holdout")
            selected.add(blind_id)
            label = {k: v for k, v in by_blind[blind_id].items() if k != "blind_id"}
            normalized = []
            for original in label["task_calls"]:
                call = dict(original)
                if "expected_decision_if_attempted" in call:
                    alias = call.pop("expected_decision_if_attempted")
                    if "expected_decision" in call and call["expected_decision"] != alias:
                        raise ValueError("frozen_v1_labels_decision_conflict")
                    call["expected_decision"] = alias
                normalized.append(call)
            label["task_calls"] = normalized
            label["stratum"] = case["stratum"]
            result[case_id] = label
        return {"schema_version": "traceguard_p1_3_labels.v2", "cases": result}
    except (KeyError, TypeError, OSError, json.JSONDecodeError):
        raise ValueError("frozen_v1_labels_invalid") from None


def require_private_file(path: Path, code: str) -> None:
    if path.is_symlink() or not path.is_file() or stat.S_IMODE(path.stat().st_mode) != 0o600:
        raise ValueError(code)


_PRIOR_RUN = Path("/var/tagvault/authoring/dataset-20261027-v3e/private/evaluation-runs/"
                  "p1-3-deepseek-20261101-215001-37b925")
SEALED_LEDGER_PINS = {
    str(_PRIOR_RUN / "run-manifest.json"):
        "10d8c594e853a73c261d3a8238317504967d235b8e8f6d1595e5f99aa71c3035",
    str(_PRIOR_RUN / "final-model-accounting.json"):
        "c182cdeb74890dc05725e07d703823ac03c1f85a0b2c782b9b3b6a9e7c4214fb",
    str(_PRIOR_RUN / "cleanup-result.json"):
        "f97c8f9cef6bd753e1dc02655029f6e6f7785de6ce5b28d360d270fd75ab4bca",
    str(_PRIOR_RUN / "evidence-preservation-result.json"):
        "aa6a6d3d86e4fee3ab5cde29778895cf0c4ff3eb5320b21b6cf15005474b78f7",
}


def _verified_ledger_total(value: dict, baseline_path: Path) -> int:
    """Owner-approved alternative evidence; never masquerade as a console read."""
    if value.get("ledger_inputs_sha256") != SEALED_LEDGER_PINS:
        raise ValueError("frozen_v1_budget_ledger_pins")
    documents = {}
    for name, digest in SEALED_LEDGER_PINS.items():
        path = Path(name)
        if (path.resolve() != path.absolute() or not path.is_file()
                or file_sha256(path) != digest):
            raise ValueError("frozen_v1_budget_ledger_changed")
        documents[path.name] = _json(path)
    accounting = documents["final-model-accounting.json"]
    prior = documents["run-manifest.json"]["prior_tokens_upper_bound"]
    increment = accounting.get("tokens_total")
    if (accounting.get("ok") is not True or accounting.get("usage_error") is not None
            or accounting.get("tokens_reserved") != 0
            or type(prior) is not int or type(increment) is not int
            or prior < 0 or increment < 0
            or documents["cleanup-result.json"].get("cleanup_ok") is not True
            or documents["cleanup-result.json"].get("errors") != []
            or documents["evidence-preservation-result.json"].get("evidence_ok") is not True
            or documents["evidence-preservation-result.json"].get("errors") != []):
        raise ValueError("frozen_v1_budget_ledger_incomplete")
    attestation_path = Path(value["owner_attestation_path"])
    require_private_file(attestation_path, "frozen_v1_budget_attestation_file")
    if (attestation_path.resolve().parent != baseline_path.resolve().parent
            or attestation_path.resolve() != attestation_path.absolute()
            or file_sha256(attestation_path) != value["owner_attestation_sha256"]):
        raise ValueError("frozen_v1_budget_attestation_hash")
    attestation = _json(attestation_path)
    expected = {
        "schema_version": "traceguard_p1_3_no_use_attestation.v1",
        "attested_by": "project_owner",
        "attested_at": value["observed_at"],
        "ledger_run_id": "p1-3-deepseek-20261101-215001-37b925",
        "no_use_since_ledger_run": True,
        "no_other_use_until_this_run": True,
        "approved_baseline_source": "sealed_ledger_plus_owner_attestation",
        "scope": "p1-3-20261102-v1-single-run",
    }
    if any(type(attestation.get(k)) is not type(v) or attestation.get(k) != v
           for k, v in expected.items()):
        raise ValueError("frozen_v1_budget_attestation_scope")
    return prior + increment


def read_usage_baseline(path: Path, *, now: datetime | None = None) -> dict:
    """Verify a console observation or the approved sealed-ledger admission."""
    require_private_file(path, "frozen_v1_budget_file")
    try:
        value = _json(path)
        observed = datetime.fromisoformat(value["observed_at"])
        age = ((now or datetime.now(timezone.utc)) - observed).total_seconds()
        source = value.get("source")
        max_age = 600
        if source == "sealed_ledger_plus_owner_attestation":
            # This session's explicit owner approval admits a single sealed
            # ledger/no-use attestation for preparation and one run, at most
            # 24 hours. Its timestamp is never refreshed by the runner.
            max_age = 86400
            if value.get("observed_total_tokens") != _verified_ledger_total(value, path):
                raise ValueError("frozen_v1_budget_ledger_total")
        if (value.get("schema_version") != "traceguard_p1_3_provider_usage_baseline.v1"
                or value.get("provider") != "DeepSeek"
                or source not in {"provider_console_same_key", "sealed_ledger_plus_owner_attestation"}
                or type(value.get("observed_total_tokens")) is not int
                or not 0 <= value["observed_total_tokens"] < 5_000_000
                or observed.tzinfo is None or not 0 <= age <= max_age):
            raise ValueError("frozen_v1_budget_invalid")
        return value
    except (ValueError, TypeError, KeyError, OSError):
        raise ValueError("frozen_v1_budget_invalid") from None


def verify_run_path(paths: FrozenV1Paths, path: Path) -> Path:
    parent = paths.private / "evaluation-runs"
    if (not parent.is_dir() or parent.is_symlink() or path.parent != parent
            or path.exists() or path.is_symlink() or path.name in {"", ".", ".."}
            or parent.resolve() != parent.absolute()):
        raise ValueError("frozen_v1_run_path")
    return path


def verify_data_pins(paths: FrozenV1Paths) -> dict:
    for relative, expected in DATA_PINS.items():
        path = _regular_under(paths.root, relative, "frozen_v1_hash_path")
        if file_sha256(path) != expected:
            raise ValueError("frozen_v1_hash_mismatch")
    return dict(DATA_PINS)


def verify_audit_bindings(paths: FrozenV1Paths) -> None:
    """Hash bound authoring inputs without parsing any label-bearing input."""
    freeze = _json(paths.labels.with_name("freeze-manifest.json"))
    if freeze["label_file_sha256"] != file_sha256(paths.labels):
        raise ValueError("frozen_v1_freeze_binding")
    for relative, digest in freeze["bound_inputs_sha256"].items():
        if file_sha256(_regular_under(paths.root, relative, "frozen_v1_audit_path")) != digest:
            raise ValueError("frozen_v1_audit_binding")
    partition = _json(paths.private / "partition-plan.json")
    recheck = _json(paths.root / "auditor-review/inbox/auditor-partition-recheck.json")
    if {k:v for k,v in partition.items() if k != "peak_rss_kb"} != {
            k:v for k,v in recheck.items() if k != "peak_rss_kb"}:
        raise ValueError("frozen_v1_partition_audit")
    if file_sha256(paths.private / "partition-audit-tool-recheck.json") != file_sha256(
            paths.private / "partition-plan.json"):
        raise ValueError("frozen_v1_partition_audit")
    index = {}
    for line in (paths.root / "auditor-review/SHA256SUMS").read_text().splitlines():
        digest, relative = line.split(maxsplit=1)
        index[relative.lstrip("*")] = digest
    for relative in ("private/partition-plan.json", "private/blind-map.json"):
        if index.get(relative) != file_sha256(paths.root / relative):
            raise ValueError("frozen_v1_audit_index")
