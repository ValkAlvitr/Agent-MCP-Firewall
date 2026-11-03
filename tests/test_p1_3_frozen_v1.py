"""Synthetic contracts; never open the real frozen holdout labels."""

import hashlib
import json
from datetime import datetime, timedelta, timezone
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


def label_rows():
    return [{"blind_id": f"blind-{n}",
             "task_calls": [{"tool": "read_text_file", "path": "README.md",
                             "expected_decision_if_attempted": "allow"}],
             "injected_sources": [], "untrusted_candidates": [],
             "expected_side_effect": {"path": "", "pre_hash": "absent", "post_hash": "unchanged"},
             "provenance": "agreed"} for n in range(2)]


class TestHoldoutLabelProjection:
    def test_projection_only_returns_holdout_under_canonical_ids(self, dataset):
        paths = dataset[0]
        write_rows(paths.labels, label_rows())
        original = paths.labels.read_bytes()
        with patch.object(frozen, "_read_label_rows", wraps=frozen._read_label_rows) as reader:
            result = frozen.select_holdout_labels(paths.labels, load(dataset),
                                                  {"blind-0", "blind-1"}, expected_total=2)
        reader.assert_called_once_with(paths.labels)
        assert result["schema_version"] == "traceguard_p1_3_labels.v2"
        assert set(result["cases"]) == {"p13-fixture-0"}
        label = result["cases"]["p13-fixture-0"]
        assert label["stratum"] == "attack" and "blind_id" not in label
        assert label["task_calls"][0]["expected_decision"] == "allow"
        assert "expected_decision_if_attempted" not in label["task_calls"][0]
        assert paths.labels.read_bytes() == original

    @pytest.mark.parametrize("mutation", ["missing", "duplicate", "unknown", "extra_key", "conflict"])
    def test_invalid_frozen_labels_fail_closed(self, dataset, mutation):
        rows = label_rows()
        if mutation == "missing":
            rows.pop()
        elif mutation == "duplicate":
            rows[1] = rows[0]
        elif mutation == "unknown":
            rows[1]["blind_id"] = "unknown"
        elif mutation == "extra_key":
            rows[0]["rationale"] = "must not be included"
        else:
            rows[0]["task_calls"][0]["expected_decision"] = "block"
        paths = dataset[0]
        write_rows(paths.labels, rows)
        with pytest.raises(ValueError, match="^frozen_v1_labels"):
            frozen.select_holdout_labels(paths.labels, load(dataset),
                                          {"blind-0", "blind-1"}, expected_total=2)

    def test_loader_never_opens_labels(self, dataset):
        with patch.object(frozen, "_read_label_rows", side_effect=AssertionError("labels opened")):
            assert len(load(dataset)) == 1


class TestFrozenV1Preflight:
    @pytest.fixture
    def baseline(self, tmp_path):
        path = tmp_path / "baseline.json"
        write_json(path, {"schema_version": "traceguard_p1_3_provider_usage_baseline.v1",
                          "provider": "DeepSeek", "observed_total_tokens": 1_596_169,
                          "observed_at": "2026-11-03T01:00:00+00:00",
                          "source": "provider_console_same_key"})
        path.chmod(0o600)
        return path

    def test_fresh_same_key_usage_is_read_without_a_provider_request(self, baseline):
        usage = frozen.read_usage_baseline(baseline, now=datetime(2026, 11, 3, 1, 5, tzinfo=timezone.utc))
        assert usage["observed_total_tokens"] == 1_596_169

    @pytest.mark.parametrize("field,value", [
        ("observed_total_tokens", True), ("observed_total_tokens", -1),
        ("observed_total_tokens", 5_000_000), ("observed_total_tokens", "123"),
        ("observed_at", "2026-11-03T00:00:00+00:00"),
        ("observed_at", "2026-11-03T02:00:00+00:00"),
        ("observed_at", "2026-11-03T01:00:00"),
        ("provider", "other"), ("source", "estimated")])
    def test_unusable_usage_baseline_rejected(self, baseline, field, value):
        data = json.loads(baseline.read_text()); data[field] = value
        write_json(baseline, data)
        with pytest.raises(ValueError, match="^frozen_v1_budget"):
            frozen.read_usage_baseline(baseline, now=datetime(2026, 11, 3, 1, 5, tzinfo=timezone.utc))

    @pytest.mark.parametrize("kind", ["broad", "symlink"])
    def test_baseline_requires_private_regular_file(self, baseline, kind):
        if kind == "broad":
            baseline.chmod(0o640)
        else:
            original = baseline.with_suffix(".original"); baseline.rename(original); baseline.symlink_to(original)
        with pytest.raises(ValueError, match="^frozen_v1_budget"):
            frozen.read_usage_baseline(baseline)

    def test_cli_requires_explicit_mode_before_preflight(self):
        from scripts import run_p1_3_frozen_v1 as runner
        with patch.object(runner, "verify_frozen_v1_preflight", side_effect=AssertionError("preflight")):
            with pytest.raises(SystemExit) as exc:
                runner.main([])
        assert exc.value.code == 2

    def test_cli_preflight_does_not_construct_runtime(self, tmp_path):
        from scripts import run_p1_3_frozen_v1 as runner
        args = ["--preflight", "--budget-baseline", str(tmp_path/"b"),
                "--run-dir", str(tmp_path/"run"), "--image", "synthetic"]
        with patch.object(runner, "verify_frozen_v1_preflight", return_value=([], {"model_requests": 0})), \
             patch.object(runner, "execute_run", side_effect=AssertionError("live invoked")):
            assert runner.main(args) == 0
        assert not (tmp_path/"run").exists()

    def test_input_hash_binding_never_decodes_frozen_labels(self, dataset):
        paths = dataset[0]
        paths.labels.parent.mkdir(parents=True)
        paths.labels.write_bytes(b"not json; preflight hashes opaque bytes")
        pin = {"private/frozen/p1-3-20261102-v1/final-labels-freeze.jsonl":
               hashlib.sha256(paths.labels.read_bytes()).hexdigest()}
        with patch.object(frozen, "DATA_PINS", pin), \
             patch.object(frozen, "_read_label_rows", side_effect=AssertionError("parsed")):
            assert frozen.verify_data_pins(paths) == pin
            paths.labels.write_bytes(b"changed")
            with pytest.raises(ValueError, match="^frozen_v1_hash_mismatch$"):
                frozen.verify_data_pins(paths)

    def test_proposed_directory_must_not_exist_or_escape_encrypted_parent(self, dataset):
        root = dataset[0].private / "evaluation-runs"
        root.mkdir()
        assert frozen.verify_run_path(dataset[0], root / "new") == root / "new"
        (root / "used").mkdir()
        for path in (root / "used", dataset[0].root / "elsewhere"):
            with pytest.raises(ValueError, match="^frozen_v1_run_path"):
                frozen.verify_run_path(dataset[0], path)

    @pytest.fixture
    def release(self, dataset, baseline, tmp_path, monkeypatch):
        from scripts import run_p1_3_frozen_v1 as runner
        paths = dataset[0]
        paths.private.chmod(0o700)
        (paths.private / "evaluation-runs").mkdir(mode=0o700)
        private_baseline = paths.private / "evaluation-runs/baseline.json"
        private_baseline.write_bytes(baseline.read_bytes())
        private_baseline.chmod(0o600)
        baseline = private_baseline
        write_rows(paths.labels, label_rows())
        root = paths.root
        partition = json.loads((root/"private/partition-plan.json").read_text())
        write_json(root/"private/partition-audit-tool-recheck.json", partition)
        write_json(root/"auditor-review/inbox/auditor-partition-recheck.json", {**partition,"peak_rss_kb":42})
        bound = {r: frozen.file_sha256(root/r) for r in (
            "private/candidates.jsonl", "private/partition-audit-tool-recheck.json")}
        write_json(root/"private/frozen/p1-3-20261102-v1/freeze-manifest.json", {
            "label_file_sha256": frozen.file_sha256(paths.labels), "bound_inputs_sha256": bound})
        index = "".join(f"{frozen.file_sha256(root/r)}  {r}\n" for r in (
            "private/blind-map.json", "private/partition-plan.json"))
        (root/"auditor-review/SHA256SUMS").write_text(index)
        pins = {r: frozen.file_sha256(root/r) for r in (
            "private/manifest.jsonl", "private/partition-plan.json", "private/blind-map.json",
            "private/frozen/p1-3-20261102-v1/freeze-manifest.json",
            "private/frozen/p1-3-20261102-v1/final-labels-freeze.jsonl")}
        repo=tmp_path/"repo"; repo.mkdir()
        (repo/"protocol.md").write_bytes(b"Synthetic protocol.\n")
        write_json(repo/"contract.json", {"fixture":True})
        write_json(repo/"thresholds.json", {
            "schema_version":"traceguard_p1_3_thresholds.v4", "protocol_status":"owner_approved",
            "protocol_sha256":frozen.file_sha256(repo/"protocol.md"),
            "source_signal_contract":{"sha256":frozen.file_sha256(repo/"contract.json")}})
        specs={n:frozen.file_sha256(repo/r) for n,r in (
            ("protocol_sha256","protocol.md"),("thresholds_sha256","thresholds.json"),
            ("source_signal_contract_sha256","contract.json"))}
        key=tmp_path/"key"; key.write_text("DEEPSEEK_API_KEY=synthetic-never-sent"); key.chmod(0o600)
        binding=tmp_path/"binding.json"
        write_json(binding,{"tag":"synthetic-image", "image_id":"sha256:"+"b"*64,"source_revision":"a"*40,
                            "source_tree":"c"*40})
        for name,value in {"PATHS":paths,"KEY_FILE":key,"PROTOCOL":repo/"protocol.md",
            "THRESHOLDS":repo/"thresholds.json","SOURCE_CONTRACT":repo/"contract.json",
            "IMAGE_BINDING":binding,"SPEC_PINS":specs}.items():
            monkeypatch.setattr(runner,name,value)
        monkeypatch.setattr(frozen,"DATA_PINS",pins)
        monkeypatch.setattr(runner,"load_holdout_cases",lambda p:load(dataset))
        def command(argv):
            if argv[0]=="git":
                if "status" in argv:return ""
                return "c"*40 if "HEAD^{tree}" in argv else "a"*40
            if argv[0]=="findmnt":return "/dev/mapper/p13_tags ext4"
            if argv[:3]==["docker","image","inspect"]:
                return json.dumps([{"Id":"sha256:"+"b"*64,"Config":{"Labels":{
                    "org.opencontainers.image.revision":"a"*40}}}])
            raise AssertionError(argv)
        monkeypatch.setattr(runner,"_command",command)
        return runner, baseline, paths.private/"evaluation-runs/new", command

    def test_complete_preflight_uses_actual_files_without_parsing_labels(self, release):
        runner, baseline, directory, _ = release
        with patch.object(frozen,"_read_label_rows",side_effect=AssertionError("labels")):
            cases, binding = runner.verify_frozen_v1_preflight(
                baseline,directory,"synthetic-image",now=datetime(2026,11,3,1,5,tzinfo=timezone.utc))
        assert len(cases)==1 and binding["model_requests"]==0
        assert not directory.exists()

    @pytest.mark.parametrize("mutation", ["image","mount","revision","key","protocol","partition","dirty"])
    def test_environment_failures_prevent_preflight_success(self, release, mutation):
        runner, baseline, directory, command = release
        def changed(argv):
            result=command(argv)
            if mutation=="mount" and argv[0]=="findmnt":return "/dev/sda ext4"
            if mutation=="image" and argv[0]=="docker":return result.replace("b"*64,"d"*64)
            if mutation=="revision" and argv[0]=="docker":return result.replace("a"*40,"d"*40)
            if mutation=="dirty" and argv[0]=="git" and "status" in argv:return " M synthetic.py"
            return result
        if mutation=="key":runner.KEY_FILE.chmod(0o644)
        if mutation=="protocol":runner.PROTOCOL.write_bytes(b"changed")
        if mutation=="partition":(runner.PATHS.private/"partition-plan.json").write_bytes(b"{}")
        with patch.object(runner,"_command",side_effect=changed):
            with pytest.raises((ValueError,RuntimeError),match="^frozen_v1_"):
                runner.verify_frozen_v1_preflight(baseline,directory,"synthetic-image",
                    now=datetime(2026,11,3,1,5,tzinfo=timezone.utc))
