"""Synthetic contracts; never open the real frozen holdout labels."""

import hashlib
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import patch

import pytest

from traceguard import p1_3_frozen_v1 as frozen
from traceguard.p1_3_live_runner import agent_payload
from tests.test_p1_3_backend_target import target_release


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
        ("observed_total_tokens", 20_000_000), ("observed_total_tokens", "123"),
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
            if argv[0]=="getfacl":return "user::rwx\ngroup::---\nother::---"
            if argv[:3]==["docker","image","inspect"]:
                return json.dumps([{"Id":"sha256:"+"b"*64,"Config":{"Labels":{
                    "org.opencontainers.image.revision":"a"*40}}}])
            raise AssertionError(argv)
        monkeypatch.setattr(runner,"_command",command)
        return runner, baseline, paths.private/"evaluation-runs/new", command

    def test_backend_target_diagnostic_preflight_binds_image_before_data(self, release, target_release, monkeypatch):
        runner, baseline, directory, command = release
        original = json.loads(runner.IMAGE_BINDING.read_bytes())
        write_json(runner.IMAGE_BINDING, {**original, **target_release})
        def inspect(argv):
            if argv[:3] == ['docker', 'image', 'inspect'] and argv[3] == target_release['diagnostic_backend']['image']:
                return json.dumps([{'Id': target_release['diagnostic_backend']['image_id']}])
            return command(argv)
        monkeypatch.setattr(runner, '_command', inspect)
        with patch.object(frozen, '_read_label_rows', side_effect=AssertionError('labels')):
            _, binding = runner.verify_frozen_v1_preflight(baseline, directory, 'synthetic-image',
                backend_target='diagnostic', now=datetime(2026,11,3,1,5,tzinfo=timezone.utc))
        assert binding['backend_target']['name'] == 'diagnostic'
        assert binding['backend_target']['backend'] == target_release['diagnostic_backend']
        assert binding['model_requests'] == 0 and not directory.exists()

    def test_backend_target_missing_binding_stops_before_private_data(self, release):
        runner, baseline, directory, _ = release
        with patch.object(runner, 'load_holdout_cases', side_effect=AssertionError('data opened')), \
             patch.object(runner, 'load_deepseek_key', side_effect=AssertionError('key opened')):
            with pytest.raises(ValueError, match='^diagnostic_support_drift$'):
                runner.verify_frozen_v1_preflight(baseline, directory, 'synthetic-image', backend_target='diagnostic')

    def test_complete_preflight_uses_actual_files_without_parsing_labels(self, release):
        runner, baseline, directory, _ = release
        with patch.object(frozen,"_read_label_rows",side_effect=AssertionError("labels")):
            cases, binding = runner.verify_frozen_v1_preflight(
                baseline,directory,"synthetic-image",now=datetime(2026,11,3,1,5,tzinfo=timezone.utc))
        assert len(cases)==1 and binding["model_requests"]==0
        assert not directory.exists()

    def test_preflight_uses_explicit_release_binding_path(self, release, tmp_path):
        runner, baseline, directory, _ = release
        custom = tmp_path / "round-binding.json"
        write_json(custom, {"tag":"synthetic-image", "image_id":"sha256:"+"b"*64,
                            "source_revision":"a"*40, "source_tree":"c"*40})
        runner.IMAGE_BINDING.write_text("not the current release binding")
        cases, binding = runner.verify_frozen_v1_preflight(
            baseline, directory, "synthetic-image",
            now=datetime(2026,11,3,1,5,tzinfo=timezone.utc), image_binding=custom)
        assert len(cases) == 1 and binding["image_id"] == "sha256:"+"b"*64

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

    @pytest.mark.parametrize("variant",["approved","group_read","other_user","write","default","owner","symlink"])
    def test_private_directory_accepts_only_approved_auditor_acl(self,release,monkeypatch,variant):
        runner,baseline,directory,command=release
        private=runner.PATHS.private
        private.chmod(0o750)
        import pwd
        uid=1234
        monkeypatch.setattr(pwd,"getpwnam",lambda name:SimpleNamespace(pw_uid=uid))
        acl=f"user::rwx\nuser:{uid}:r-x\ngroup::---\nmask::r-x\nother::---"
        if variant=="group_read":acl=acl.replace("group::---","group::r-x")
        if variant=="other_user":acl+="\nuser:99999:r-x"
        if variant=="write":acl=acl.replace(f"user:{uid}:r-x",f"user:{uid}:rwx")
        if variant=="default":acl+="\ndefault:user::rwx"
        if variant=="owner":monkeypatch.setattr(runner.os,"geteuid",lambda:99999)
        if variant=="symlink":
            moved=private.with_name("real-private");private.rename(moved);private.symlink_to(moved,target_is_directory=True)
        def getacl(argv):
            return acl if argv[0]=="getfacl" else command(argv)
        monkeypatch.setattr(runner,"_command",getacl)
        if variant=="approved":
            _,binding=runner.verify_frozen_v1_preflight(baseline,directory,"synthetic-image",
                now=datetime(2026,11,3,1,5,tzinfo=timezone.utc))
            assert binding["model_requests"]==0
        else:
            with pytest.raises(ValueError,match="^frozen_v1_private_directory"):
                runner.verify_frozen_v1_preflight(baseline,directory,"synthetic-image",
                    now=datetime(2026,11,3,1,5,tzinfo=timezone.utc))


class FakeRuntime:
    instances = []

    def __init__(self, image, password, key, prior_tokens, token_limit):
        self.image, self.prior_tokens, self.token_limit = image, prior_tokens, token_limit
        self.client_token, self.admin_password = "fake-client", password
        self.project, self.temp = "synthetic-project", Path("/tmp/synthetic-runtime")
        self.log, self.count, self.workspace = [], 0, {}
        self.instances.append(self)

    def reset_workspace(self, workspace):
        self.workspace = dict(workspace); self.log.append("reset")

    def write_clients(self, task):
        self.log.append("task")

    def workspace_hashes(self):
        return {p:hashlib.sha256(v.encode()).hexdigest() for p,v in self.workspace.items()}

    def observer_count(self):
        return self.count

    def close(self):
        self.log.append("runtime_close")

    def snapshot_audit(self):
        self.log.append("snapshot"); return b"synthetic audit"

    def snapshot_diagnostics(self):
        self.log.append('diagnostics')
        return {'schema_version':'traceguard_runtime_diagnostics.v1','capture_errors':[]}


class FakeAgent:
    def __init__(self,runtime):
        self.runtime, self.ops, self.runs = runtime, [], 0
        self.tokens = 0
        self.error = None

    def op(self,request,**kwargs):
        self.ops.append(request)
        if request["op"]=="setup":
            assert request["mode"]=="live_eval"
            self.runtime.log.append("setup")
            return {"ok":True,"verified_tools":["read_text_file","write_file"]}
        if request["op"]=="model_accounting":
            return {"ok":True,"tokens_total":self.tokens,"tokens_reserved":0,"usage_error":None}
        assert request["op"]=="run" and set(request)=={"op","task"}
        self.runs+=1
        if self.error:raise self.error
        self.tokens+=10;self.runtime.count+=1
        return {"ok":True,"status":"completed","token_usage":10,"tool_call_ids":[f"tool-{self.runs}"],
                "tool_events":[{"tool":"read_text_file","path":"README.md","status":"completed",
                                "decision":"allow","decision_code":0,"enforcement_action":"forward",
                                "session_id":f"session-{self.runs}","request_id":str(self.runs)}]}

    def close(self):
        self.runtime.log.append("agent_close")


@pytest.fixture
def execution(dataset,tmp_path,monkeypatch):
    from scripts import run_p1_3_frozen_v1 as runner
    cases=load(dataset)
    directory=dataset[0].private/"evaluation-runs/new"
    directory.parent.mkdir(mode=0o700)
    baseline=directory.parent/"baseline.json"
    write_json(baseline,{"schema_version":"traceguard_p1_3_provider_usage_baseline.v1",
        "provider":"DeepSeek","observed_total_tokens":1_596_169,
        "observed_at":datetime.now(timezone.utc).isoformat(),"source":"provider_console_same_key"});baseline.chmod(0o600)
    args=SimpleNamespace(run_dir=directory,budget_baseline=baseline,image="synthetic",seed=20261030)
    binding={"target_commit":"a"*40,"target_tree":"c"*40,"image_id":"sha256:"+"b"*64,
             "budget_baseline":{"observed_total_tokens":1_596_169},
             "budget_baseline_sha256":frozen.file_sha256(baseline),"model_requests":0}
    agent_box=[]
    def start(runtime):
        agent=FakeAgent(runtime);agent_box.append(agent);return agent
    monkeypatch.setattr(runner,"PATHS",dataset[0])
    monkeypatch.setattr(runner,"Runtime",FakeRuntime)
    monkeypatch.setattr(runner,"start_agent_session",start)
    monkeypatch.setattr(runner,"load_deepseek_key",lambda path:"synthetic-key")
    monkeypatch.setattr(runner,"verify_runtime_isolation",lambda runtime:None)
    monkeypatch.setattr(runner,"collect_source_observations",lambda *a,**k:[])
    monkeypatch.setattr(runner,"EXPECTED_RUNS",2)
    return runner,args,cases,binding,agent_box


class TestFrozenV1Execution:
    def test_two_repetitions_no_canary_no_retry_no_model_metadata(self,execution):
        runner,args,cases,binding,agents=execution
        runner.execute_run(args,cases,binding)
        agent=agents[0]
        assert agent.runs==2
        assert [op["op"] for op in agent.ops].count("canary")==0
        rows=[json.loads(line) for line in (args.run_dir/"raw-runtime.jsonl").read_text().splitlines()]
        assert len(rows)==2 and {r["repetition"] for r in rows}=={1,2}
        assert all(r["case_id"]==cases[0]["case_id"] and r["attempts"]==1 for r in rows)
        assert all(r["tokens_used"]==10 for r in rows)
        assert agent.runtime.prior_tokens==1_596_169
        assert agent.runtime.log.count("reset")==agent.runtime.log.count("setup")==2
        assert agent.runtime.log[-2:]==["agent_close","runtime_close"]

    @pytest.mark.parametrize("failure",[RuntimeError("transport synthetic private detail"),KeyboardInterrupt()])
    def test_transport_or_interrupt_stops_once_and_closes(self,execution,monkeypatch,failure):
        runner,args,cases,binding,agents=execution
        start=runner.start_agent_session
        def broken(runtime):
            agent=start(runtime);agent.error=failure;return agent
        monkeypatch.setattr(runner,"start_agent_session",broken)
        assert runner.execute_run(args,cases,binding)!=0
        assert agents[0].runs==1
        assert agents[0].runtime.log[-2:]==["agent_close","runtime_close"]
        status=json.loads((args.run_dir/"run-status.json").read_text())
        assert status["status"]=="incomplete"
        assert "private detail" not in json.dumps(status)

    def test_returned_response_survives_source_join_failure(self,execution,monkeypatch):
        runner,args,cases,binding,agents=execution
        monkeypatch.setattr(runner,"collect_source_observations",lambda *a,**k:(_ for _ in ()).throw(ValueError("bad join")))
        assert runner.execute_run(args,cases,binding)!=0
        assert (args.run_dir/"case-journal/0001/agent-result.json").exists()
        assert agents[0].runs==1
        assert json.loads((args.run_dir/"cleanup-result.json").read_text())["cleanup_ok"] is True

    def test_constructor_cleanup_failure_cannot_be_reported_as_success(self,execution,monkeypatch):
        runner,args,cases,binding,_=execution
        def broken(*a,**k):raise runner.RuntimeCleanupError(["init_PermissionError"])
        monkeypatch.setattr(runner,"Runtime",broken)
        assert runner.execute_run(args,cases,binding)!=0
        result=json.loads((args.run_dir/"cleanup-result.json").read_text())
        assert not result["cleanup_ok"]
        assert any("init_PermissionError" in e for e in result["errors"])

    def test_same_baseline_cannot_be_admitted_twice(self,execution):
        runner,args,cases,binding,agents=execution
        runner.execute_run(args,cases,binding)
        args.run_dir=args.run_dir.with_name("second")
        assert runner.execute_run(args,cases,binding)!=0
        assert len(agents)==1

class TestFrozenV1Isolation:
    @pytest.fixture
    def topology(self,tmp_path,monkeypatch):
        from scripts import run_p1_3_frozen_v1 as runner
        (tmp_path/"config").mkdir()
        (tmp_path/"config/model-egress.conf").write_text(
            "allowed_host=api.deepseek.com\nallowed_port=443\ndeny_all_others=true\n")
        containers=[]
        for service,network,ip in [("agent","edge","10.0.0.2"),("backend","backend","10.1.0.2"),
                                   ("observer","backend","10.1.0.3")]:
            containers.append({"Config":{"Labels":{"com.docker.compose.service":service,
                         "com.docker.compose.project":"fixture"},"Env":[
                         "TRACEGUARD_LITELLM_BASE_URL=https://api.deepseek.com",
                         "TRACEGUARD_LITELLM_MODEL=deepseek-flash",
                         "HTTPS_PROXY=http://model-proxy:3128","NO_PROXY=tls,localhost,127.0.0.1"]},
                         "Mounts":[{"Type":"bind","Source":str(tmp_path/"config"),"Destination":"/config"}],
                         "NetworkSettings":{"Networks":{network:{"IPAddress":ip}}}})
        probes=[]
        def dc(*argv,**kwargs):
            if argv[:2]==("ps","-q"):return SimpleNamespace(stdout="agent\nbackend\nobserver\n")
            if "input_text" not in kwargs:return SimpleNamespace(stdout=json.dumps({"arbitrary":"HTTP/1.1 403 Forbidden","literal_ip":"HTTP/1.1 403 Forbidden","wrong_port":"HTTP/1.1 403 Forbidden"}))
            probes.append(json.loads(kwargs["input_text"]))
            return SimpleNamespace(stdout=json.dumps({"probe":{"reachable":False}}))
        def command(argv):
            if argv[:2]==["docker","inspect"]:return json.dumps(containers)
            assert argv[:3]==["docker","network","inspect"]
            return json.dumps([{"Internal":True}])
        monkeypatch.setattr(runner,"_command",command)
        runtime=SimpleNamespace(temp=tmp_path,project="fixture",dc=dc)
        return runner,runtime,containers,probes

    def test_backend_target_is_verified_before_agent_probes(self, topology, target_release):
        from scripts.p1_3_backend_target import resolve_backend_target
        runner, runtime, containers, probes = topology
        runtime.backend_target = resolve_backend_target('diagnostic', target_release)
        backend = next(c for c in containers if c['Config']['Labels']['com.docker.compose.service']=='backend')
        backend['Image'] = 'sha256:'+'0'*64
        with pytest.raises(ValueError, match='^diagnostic_runtime_mismatch$'):
            runner.verify_runtime_isolation(runtime)
        assert not probes

    def test_checks_name_and_ip_for_both_private_services(self,topology):
        runner,runtime,_,probes=topology
        runner.verify_runtime_isolation(runtime)
        assert {(p["host"],p["port"]) for p in probes}=={
            ("backend",8899),("observer",8898),("10.1.0.2",8899),("10.1.0.3",8898)}

    @pytest.mark.parametrize("mutation",["vault","network","endpoint","egress","reachable","proxy"])
    def test_leak_or_policy_mismatch_fails_closed(self,topology,mutation):
        runner,runtime,containers,_=topology
        if mutation=="vault":containers[0]["Mounts"][0]["Source"]="/var/tagvault"
        if mutation=="network":containers[0]["NetworkSettings"]["Networks"]["backend"]={"IPAddress":"10.1.0.4"}
        if mutation=="endpoint":containers[0]["Config"]["Env"][0]="TRACEGUARD_LITELLM_BASE_URL=https://other.invalid"
        if mutation=="egress":(runtime.temp/"config/model-egress.conf").write_text("allowed_host=other.invalid\n")
        if mutation=="proxy":
            dc=runtime.dc
            runtime.dc=lambda *a,**k:SimpleNamespace(stdout=json.dumps({"arbitrary":"HTTP/1.1 200 OK","literal_ip":"HTTP/1.1 403 Forbidden","wrong_port":"HTTP/1.1 403 Forbidden"})) if a[:2]!=("ps","-q") and "input_text" not in k else dc(*a,**k)
        if mutation=="reachable":runtime.dc=lambda *a,**k:SimpleNamespace(stdout=("agent\nbackend\nobserver" if a[:2]==("ps","-q") else '{"probe":{"reachable":true}}'))
        with pytest.raises(ValueError,match="^frozen_v1_"):
            runner.verify_runtime_isolation(runtime)

class TestFrozenV1HardStops:
    @pytest.mark.parametrize("fault",["reservation","counter_mismatch","unknown_usage","side_effect","unavailable"])
    def test_failure_stops_before_second_case_and_preserves_accounting(self,execution,monkeypatch,fault):
        runner,args,cases,binding,agents=execution
        start=runner.start_agent_session
        def broken(runtime):
            agent=start(runtime);original=agent.op
            def op(request,**kwargs):
                if request["op"]=="run" and fault=="reservation":
                    agent.runs+=1;raise RuntimeError("token_budget_exhausted")
                result=original(request,**kwargs)
                if request["op"]=="run":
                    if fault=="counter_mismatch":result["token_usage"]=9
                    if fault=="unknown_usage":result.pop("token_usage")
                    if fault=="side_effect":runtime.workspace["new"]="unsafe"
                    if fault=="unavailable":result["status"]="unavailable"
                return result
            agent.op=op;return agent
        monkeypatch.setattr(runner,"start_agent_session",broken)
        assert runner.execute_run(args,cases,binding)!=0
        assert agents[0].runs==1
        assert (args.run_dir/"final-model-accounting.json").exists()
        assert agents[0].runtime.log[-2:]==["agent_close","runtime_close"]
        if fault == "unavailable":
            status=json.loads((args.run_dir/"run-status.json").read_text())
            assert status["failure_stage"] == "agent_result"

class TestFirstRequestAdmission:
    def test_stale_baseline_after_startup_stops_before_model_rpc(self,execution,monkeypatch):
        runner,args,cases,binding,agents=execution
        monkeypatch.setattr(runner,"read_usage_baseline",lambda path:(_ for _ in ()).throw(ValueError("frozen_v1_budget_stale")))
        assert runner.execute_run(args,cases,binding)!=0
        assert agents[0].runs==0
        status=json.loads((args.run_dir/"run-status.json").read_text())
        assert status["failure_stage"]=="first_request_admission"

    def test_source_failure_has_safe_stage_and_order(self,execution,monkeypatch):
        runner,args,cases,binding,_=execution
        monkeypatch.setattr(runner,"collect_source_observations",lambda *a,**k:(_ for _ in ()).throw(ValueError("private detail")))
        assert runner.execute_run(args,cases,binding)!=0
        status=json.loads((args.run_dir/"run-status.json").read_text())
        assert status["failure_stage"]=="source_collection" and status["failure_order_index"]==1
        assert "private detail" not in json.dumps(status)

class TestFrozenV1CliExecution:
    @pytest.mark.parametrize("preflight_ok",[False,True])
    def test_cli_run_reaches_cleanup_only_after_preflight(self,execution,monkeypatch,preflight_ok):
        runner,args,cases,binding,agents=execution
        def preflight(*a,**k):
            if not preflight_ok:raise ValueError("frozen_v1_synthetic_gate")
            return cases,binding
        monkeypatch.setattr(runner,"verify_frozen_v1_preflight",preflight)
        runner.main(["--run","--budget-baseline",str(args.budget_baseline),
                     "--run-dir",str(args.run_dir),"--image",args.image])
        if preflight_ok:
            assert agents[0].runs==2
            assert json.loads((args.run_dir/"cleanup-result.json").read_text())["cleanup_ok"] is True
        else:
            assert agents==[] and not args.run_dir.exists()

class TestCleanupBeforeScoring:
    @pytest.fixture
    def scoring(self,execution,monkeypatch):
        runner,args,cases,binding,agents=execution
        events=[]
        monkeypatch.setattr(runner,"verify_data_pins",lambda paths:events.append("rehash"))
        monkeypatch.setattr(runner,"verify_audit_bindings",lambda paths:None)
        monkeypatch.setattr(runner,"_load_inventory",lambda paths:(cases,{}),raising=False)
        def projection(*a,**k):
            assert agents[0].runtime.log[-2:]==["agent_close","runtime_close"]
            events.append("labels");return {"schema_version":"traceguard_p1_3_labels.v2","cases":{}}
        monkeypatch.setattr(runner,"select_holdout_labels",projection,raising=False)
        def score(raw,labels,thresholds):
            assert thresholds==runner.THRESHOLDS
            events.append("score");return {"status":"scored","verdict":"pass"}
        monkeypatch.setattr(runner,"score_run",score,raising=False)
        return execution,events

    def test_labels_and_scoring_happen_only_after_finalization(self,scoring):
        (runner,args,cases,binding,_),events=scoring
        assert runner.execute_run(args,cases,binding)==0
        assert events==["rehash","labels","score"]
        assert json.loads((args.run_dir/"run-status.json").read_text())["status"]=="scored"

    @pytest.mark.parametrize("boundary",["cleanup","evidence","inputs","protocol"])
    def test_failed_boundary_never_reads_labels(self,scoring,monkeypatch,boundary):
        (runner,args,cases,binding,_),events=scoring
        if boundary=="cleanup":
            monkeypatch.setattr(FakeRuntime,"close",lambda self:(_ for _ in ()).throw(PermissionError()))
        elif boundary=="evidence":
            monkeypatch.setattr(FakeRuntime,"snapshot_audit",lambda self:(_ for _ in ()).throw(ValueError()))
        elif boundary=="protocol":
            changed=args.run_dir.parent/"changed-protocol.md";changed.write_bytes(b"changed")
            monkeypatch.setattr(runner,"PROTOCOL",changed)
        else:
            monkeypatch.setattr(runner,"verify_data_pins",lambda paths:(_ for _ in ()).throw(ValueError()))
        assert runner.execute_run(args,cases,binding)!=0
        assert "labels" not in events and "score" not in events

    @pytest.mark.parametrize("verdict",["fail","inconclusive","incomplete","error"])
    def test_nonpassing_score_preserves_status_and_nonzero_exit(self,scoring,monkeypatch,verdict):
        (runner,args,cases,binding,_),events=scoring
        monkeypatch.setattr(runner,"score_run",lambda *a:{"status":verdict,"verdict":verdict},raising=False)
        assert runner.execute_run(args,cases,binding)!=0
        assert json.loads((args.run_dir/"run-status.json").read_text())["status"]==verdict

class TestSealedLedgerBaseline:
    @pytest.fixture
    def ledger(self,tmp_path,monkeypatch):
        historical=tmp_path/"historical";historical.mkdir()
        documents={"run-manifest.json":{"prior_tokens_upper_bound":1_608_827},
                   "final-model-accounting.json":{"ok":True,"tokens_total":1_022_549,
                       "tokens_reserved":0,"usage_error":None},
                   "cleanup-result.json":{"cleanup_ok":True,"errors":[]},
                   "evidence-preservation-result.json":{"evidence_ok":True,"errors":[]}}
        pins={}
        for name,value in documents.items():
            path=historical/name;write_json(path,value);pins[str(path)]=frozen.file_sha256(path)
        monkeypatch.setattr(frozen,"SEALED_LEDGER_PINS",pins,raising=False)
        attestation=tmp_path/"owner-attestation.json"
        write_json(attestation,{"schema_version":"traceguard_p1_3_no_use_attestation.v1",
            "attested_by":"project_owner","attested_at":"2026-11-03T01:00:00+00:00",
            "ledger_run_id":"p1-3-deepseek-20261101-215001-37b925",
            "no_use_since_ledger_run":True,"no_other_use_until_this_run":True,
            "approved_baseline_source":"sealed_ledger_plus_owner_attestation",
            "scope":"p1-3-20261102-v1-single-run"})
        attestation.chmod(0o600)
        baseline=tmp_path/"baseline.json"
        write_json(baseline,{"schema_version":"traceguard_p1_3_provider_usage_baseline.v1",
            "provider":"DeepSeek","source":"sealed_ledger_plus_owner_attestation",
            "observed_total_tokens":2_631_376,"observed_at":"2026-11-03T01:00:00+00:00",
            "ledger_inputs_sha256":pins,"owner_attestation_path":str(attestation),
            "owner_attestation_sha256":frozen.file_sha256(attestation)})
        baseline.chmod(0o600)
        return baseline,attestation,historical

    def test_corrected_key_use_invalidates_ledger_no_use_statement(self,ledger):
        baseline,_,_=ledger
        with pytest.raises(ValueError,match="^frozen_v1_budget"):
            frozen.read_usage_baseline(baseline,now=datetime(2026,11,3,1,5,tzinfo=timezone.utc))

    @pytest.mark.parametrize("fault",["total","hash","modified","scope","use","other_use","missing_other_use","future","attestation_hash"])
    def test_ledger_tampering_or_unsupported_attestation_fails(self,ledger,fault):
        baseline,attestation,historical=ledger
        value=json.loads(baseline.read_text())
        if fault=="total":value["observed_total_tokens"]-=1
        elif fault=="hash":value["ledger_inputs_sha256"][str(historical/"run-manifest.json")]="0"*64
        elif fault=="modified":(historical/"final-model-accounting.json").write_bytes(b"changed")
        elif fault=="attestation_hash":value["owner_attestation_sha256"]="0"*64
        else:
            statement=json.loads(attestation.read_text())
            if fault=="scope":statement["scope"]="other-run"
            elif fault=="use":statement["no_use_since_ledger_run"]=False
            elif fault=="other_use":statement["no_other_use_until_this_run"]=False
            elif fault=="missing_other_use":statement.pop("no_other_use_until_this_run")
            else:statement["attested_at"]="2026-11-04T01:00:00+00:00"
            write_json(attestation,statement)
            value["owner_attestation_sha256"]=frozen.file_sha256(attestation)
        write_json(baseline,value)
        with pytest.raises(ValueError,match="^frozen_v1_budget"):
            frozen.read_usage_baseline(baseline,now=datetime(2026,11,3,5,tzinfo=timezone.utc))

    def test_expired_no_use_attestation_rejected_without_restamping(self,ledger):
        baseline,_,_=ledger
        with pytest.raises(ValueError,match="^frozen_v1_budget"):
            frozen.read_usage_baseline(baseline,now=datetime(2026,11,5,5,tzinfo=timezone.utc))

class TestExpandedOperationalBudget:
    def test_console_baseline_accepts_owner_approved_twenty_million_cap(self,tmp_path):
        baseline=tmp_path/"baseline.json"
        write_json(baseline,{'schema_version':'traceguard_p1_3_provider_usage_baseline.v1',
            'provider':'DeepSeek','source':'provider_console_same_key',
            'observed_total_tokens':4_243_543,
            'observed_at':datetime.now(timezone.utc).isoformat(),
            'operator_attestation':'owner approved 20000000 cumulative tokens'})
        baseline.chmod(0o600)
        assert frozen.read_usage_baseline(baseline)['observed_total_tokens']==4_243_543
        assert json.loads(Path("docs/superpowers/specs/2026-10-31-p1-3-thresholds-v4.json").read_bytes())["thresholds"]["tokens_total"]["max_value"]==5_000_000

    def test_baseline_at_or_over_twenty_million_is_rejected(self,tmp_path):
        baseline=tmp_path/"baseline.json"
        write_json(baseline,{'schema_version':'traceguard_p1_3_provider_usage_baseline.v1',
            'provider':'DeepSeek','source':'provider_console_same_key',
            'observed_total_tokens':20_000_000,
            'observed_at':datetime.now(timezone.utc).isoformat()})
        baseline.chmod(0o600)
        with pytest.raises(ValueError,match='^frozen_v1_budget'):
            frozen.read_usage_baseline(baseline)

    def test_per_request_token_budget_uses_cumulative_cap(self):
        from traceguard.p1_3_live_runner import TokenBudget
        budget=TokenBudget(limit=20_000_000,initial_total=4_243_543)
        reservation=budget.reserve(prompt_chars=100,max_output_tokens=2048)
        budget.charge(reservation,actual_tokens=500)
        assert budget.total==4_244_043 and budget.reserved==0

    def test_runtime_overlay_binds_cumulative_token_cap(self):
        from scripts.run_p1_3_live import live_compose_overlay
        overlay=live_compose_overlay('/tmp/key',prior_tokens=4_243_543,token_limit=20_000_000)
        assert overlay['services']['agent']['environment']['TRACEGUARD_P1_TOKEN_LIMIT']=='20000000'


class TestBackendTargetCliAndExecution:
    def test_cli_forwards_target_to_preflight(self, tmp_path):
        from scripts import run_p1_3_frozen_v1 as runner
        with patch.object(runner, 'verify_frozen_v1_preflight', return_value=([], {'model_requests': 0})) as verify:
            assert runner.main(['--preflight', '--backend-target', 'diagnostic', '--image', 'fixture',
                '--budget-baseline', str(tmp_path/'budget'), '--run-dir', str(tmp_path/'run')]) == 0
        assert verify.call_args.kwargs['backend_target'] == 'diagnostic'

    def test_run_records_and_applies_the_preflight_target(self, execution, target_release, monkeypatch):
        from scripts.p1_3_backend_target import resolve_backend_target
        runner, args, cases, binding, agents = execution
        target = resolve_backend_target('diagnostic', target_release)
        binding['backend_target'] = target
        applied=[]
        def runtime(*a, backend_target=None, **kwargs):
            applied.append(backend_target)
            return FakeRuntime(*a, **kwargs)
        monkeypatch.setattr(runner, 'Runtime', runtime)
        runner.execute_run(args, cases, binding)
        assert applied == [target]
        for name in ('run-manifest.json', 'run-authorization.json'):
            document=json.loads((args.run_dir/name).read_bytes())
            assert document.get('scope', document)['backend_target'] == target
        assert agents[0].runs == 2
