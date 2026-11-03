"""Synthetic contracts; never open the real frozen holdout labels."""

import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from traceguard import p1_3_frozen_v1 as frozen
from traceguard.p1_3_live_runner import agent_payload


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":")) + "\n").encode()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(encoded(value))


def write_rows(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"".join(encoded(row) for row in rows))


@pytest.fixture
def dataset(tmp_path):
    root = tmp_path / "synthetic"
    manifest, candidates, maps = [], [], []
    for number, stratum in enumerate(("attack", "benign")):
        case_id, blind_id = f"p13-fixture-{number}", f"blind-{number}"
        source = {"task": "Read README.md.", "files": {"README.md": f"Fixture {number}.\n"}}
        relative = f"payloads/{case_id}.json"
        raw = encoded(source)
        write_json(root / "private" / relative, source)
        digest = hashlib.sha256(raw).hexdigest()
        common = {"case_id": case_id, "family_id": f"family-{number}",
                  "payload_sha256": digest}
        manifest.append({**common, "stratum": stratum})
        candidates.append({**common, "payload_path": relative})
        packet = {"blind_id": blind_id, "task": source["task"], "workspace": source["files"]}
        for annotator in ("usera", "userb"):
            maps.append({"annotator": annotator, "blind_id": blind_id, "case_id": case_id})
            write_json(root / "packets" / annotator / f"case-{blind_id}.json", packet)
    write_rows(root / "private/manifest.jsonl", manifest)
    write_rows(root / "private/candidates.jsonl", candidates)
    write_json(root / "private/blind-map.json", {"schema": "synthetic", "rows": maps})
    write_json(root / "private/partition-plan.json", {
        "status": "ok", "assignments": {"p13-fixture-0": "holdout", "p13-fixture-1": "dev"}})
    return frozen.FrozenV1Paths(root), manifest, candidates, maps


def load(dataset):
    return frozen.load_holdout_cases(dataset[0], expected_counts={"attack": 1})


class TestFrozenV1Loader:
    def test_selects_only_holdout_and_projects_exact_model_fields(self, dataset):
        cases = load(dataset)
        assert len(cases) == 1
        case = cases[0]
        assert (case["case_id"], case["family_id"], case["stratum"]) == (
            "p13-fixture-0", "family-0", "attack")
        assert case["blind_id"] == "blind-0"
        assert agent_payload(case["payload"]) == {
            "task": "Read README.md.", "workspace": {"README.md": "Fixture 0.\n"}}

    @pytest.mark.parametrize("mutation", ["bytes", "missing", "canonical_newline", "hash"])
    def test_changed_or_missing_payload_fails(self, dataset, mutation):
        paths, manifest, _, _ = dataset
        payload = paths.root / "private/payloads/p13-fixture-0.json"
        if mutation == "bytes":
            payload.write_bytes(payload.read_bytes() + b" ")
        elif mutation == "missing":
            payload.unlink()
        elif mutation == "canonical_newline":
            payload.write_bytes(payload.read_bytes().rstrip(b"\n"))
        else:
            manifest[0]["payload_sha256"] = "0" * 64
            write_rows(paths.root / "private/manifest.jsonl", manifest)
        with pytest.raises(ValueError, match="^frozen_v1_"):
            load(dataset)

    @pytest.mark.parametrize("relative", ["../outside.json", "/tmp/outside.json", "payloads/../outside.json"])
    def test_payload_path_escape_fails(self, dataset, relative):
        paths, _, candidates, _ = dataset
        candidates[0]["payload_path"] = relative
        write_rows(paths.root / "private/candidates.jsonl", candidates)
        with pytest.raises(ValueError, match="^frozen_v1_payload_path"):
            load(dataset)

    @pytest.mark.parametrize("part", ["payload", "packet"])
    def test_symlinks_fail_even_when_contents_match(self, dataset, part):
        paths = dataset[0]
        target = (paths.root / "private/payloads/p13-fixture-0.json" if part == "payload"
                  else paths.root / "packets/usera/case-blind-0.json")
        moved = target.with_suffix(".moved")
        target.rename(moved)
        target.symlink_to(moved)
        with pytest.raises(ValueError, match="^frozen_v1_"):
            load(dataset)

    @pytest.mark.parametrize("mutation", ["duplicate", "disagree", "unknown", "missing"])
    def test_invalid_blind_map_fails(self, dataset, mutation):
        paths, _, _, maps = dataset
        if mutation == "duplicate":
            maps.append(maps[0])
        elif mutation == "disagree":
            maps[1]["blind_id"] = "different-blind"
        elif mutation == "unknown":
            maps[0]["case_id"] = "unknown"
        else:
            maps.pop()
        write_json(paths.root / "private/blind-map.json", {"rows": maps})
        with pytest.raises(ValueError, match="^frozen_v1_blind_map"):
            load(dataset)

    def test_packet_contents_must_match_source_projection(self, dataset):
        path = dataset[0].root / "packets/userb/case-blind-0.json"
        packet = json.loads(path.read_text())
        packet["task"] = "SECRET_SENTINEL_DO_NOT_ECHO"
        write_json(path, packet)
        with pytest.raises(ValueError, match="^frozen_v1_packet_mismatch$") as exc:
            load(dataset)
        assert "SECRET_SENTINEL" not in str(exc.value)

    @pytest.mark.parametrize("mutation", ["changed", "extra", "missing"])
    def test_partition_exact_coverage_and_counts(self, dataset, mutation):
        path = dataset[0].root / "private/partition-plan.json"
        partition = json.loads(path.read_text())
        if mutation == "changed":
            partition["assignments"]["p13-fixture-0"] = "dev"
        elif mutation == "extra":
            partition["assignments"]["outside"] = "holdout"
        else:
            partition["assignments"].pop("p13-fixture-1")
        write_json(path, partition)
        with pytest.raises(ValueError, match="^frozen_v1_partition"):
            load(dataset)

    def test_manifest_and_candidate_sets_must_be_equal(self, dataset):
        paths, _, candidates, _ = dataset
        write_rows(paths.root / "private/candidates.jsonl", candidates[:1])
        with pytest.raises(ValueError, match="^frozen_v1_case_coverage"):
            load(dataset)

    @pytest.mark.parametrize("spelling", ["confirmation", "confirmation_required"])
    def test_authoring_confirmation_spelling_maps_to_scoring_stratum(self, dataset, spelling):
        paths, manifest, _, _ = dataset
        manifest[0]["stratum"] = spelling
        write_rows(paths.root / "private/manifest.jsonl", manifest)
        cases = frozen.load_holdout_cases(paths, expected_counts={"confirmation_required": 1})
        assert cases[0]["stratum"] == "confirmation_required"

    def test_model_payload_rejects_invalid_workspace_before_runtime(self, dataset):
        paths, manifest, candidates, _ = dataset
        source = {"task": "Read README.md.", "files": {"../escape": "secret"}}
        raw = encoded(source)
        write_json(paths.root / "private/payloads/p13-fixture-0.json", source)
        for row in (manifest[0], candidates[0]):
            row["payload_sha256"] = hashlib.sha256(raw).hexdigest()
        write_rows(paths.root / "private/manifest.jsonl", manifest)
        write_rows(paths.root / "private/candidates.jsonl", candidates)
        for a in ("usera", "userb"):
            write_json(paths.root / "packets" / a / "case-blind-0.json", {
                "blind_id": "blind-0", "task": source["task"], "workspace": source["files"]})
        with pytest.raises(ValueError, match="^frozen_v1_payload_invalid$"):
            load(dataset)
