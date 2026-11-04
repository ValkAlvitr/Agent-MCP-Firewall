#!/usr/bin/env python3
"""Versioned, explicit-mode evaluation of the approved P1-3 frozen-v1 holdout."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pwd
import secrets
import stat
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from scripts.p1_3_backend_target import (
    resolve_backend_target, verify_backend_image, verify_running_backend,
)

from traceguard.p1_3_frozen_v1 import (
    FrozenV1Paths, _load_inventory, file_sha256, load_holdout_cases, read_usage_baseline,
    require_private_file, verify_audit_bindings, verify_data_pins, verify_run_path,
    select_holdout_labels,
)
from traceguard.p1_3_live_runner import agent_payload, load_deepseek_key, randomized_schedule
from traceguard.p1_3_evaluation import RawRunRecord, score_run
from scripts.run_p1_3_live import (
    Runtime, RuntimeCleanupError, capture_case_response, collect_source_observations,
    collect_source_observations_v4, seal_workspace_before,
    finalize_run, seal_private_bytes, seal_private_json, start_agent_session, write_private_json,
)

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
TOKEN_LIMIT = 20_000_000
EXPECTED_RUNS = 860


def _command(argv: list[str]) -> str:
    result = subprocess.run(argv, cwd=REPO, capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError("frozen_v1_command_failed")
    return result.stdout.strip()


def verify_private_directory(path: Path) -> None:
    """Honor the approved auditor ACL without granting group/world access."""
    if path.is_symlink() or not path.is_dir() or path.stat().st_uid != os.geteuid():
        raise ValueError("frozen_v1_private_directory_owner")
    mode = stat.S_IMODE(path.stat().st_mode)
    minimal = {"user::rwx", "group::---", "other::---"}
    expected = minimal
    if mode == 0o750:
        try:
            auditor = pwd.getpwnam("auditor").pw_uid
        except KeyError:
            raise ValueError("frozen_v1_private_directory_auditor") from None
        expected = minimal | {f"user:{auditor}:r-x", "mask::r-x"}
    elif mode != 0o700:
        raise ValueError("frozen_v1_private_directory_mode")
    entries = _command(["getfacl", "-cpnE", "--", str(path)]).splitlines()
    if len(entries) != len(expected) or set(entries) != expected:
        raise ValueError("frozen_v1_private_directory_acl")


def verify_frozen_v1_preflight(baseline: Path, run_dir: Path, image: str,
                              *, image_binding: Path | None = None,
                              backend_target: str = "official",
                              now: datetime | None = None, profile=None, formal=False) -> tuple[list[dict], dict]:
    """Local commands and hash checks only; never parse labels or call HTTP."""
    normative = profile.verify_normative(formal=formal) if profile is not None else None
    binding = json.loads((image_binding or IMAGE_BINDING).read_bytes())
    if profile is not None and (backend_target != profile.required_backend
            or binding.get("run_profile") != normative):
        raise ValueError("frozen_v2_profile_binding")
    selected_backend = resolve_backend_target(backend_target, binding)
    verify_backend_image(selected_backend, _command)
    usage = read_usage_baseline(baseline, now=now)
    verify_private_directory(PATHS.private)
    verify_run_path(PATHS, run_dir)
    if not baseline.resolve().is_relative_to(PATHS.private.resolve()):
        # Observations are private evidence and must live on the encrypted mount.
        raise ValueError("frozen_v1_budget_path")
    mount = _command(["findmnt", "-n", "-T", str(PATHS.private), "-o", "SOURCE,FSTYPE"])
    if mount.split() != ["/dev/mapper/p13_tags", "ext4"]:
        raise ValueError("frozen_v1_encrypted_mount")
    hashes = verify_data_pins(PATHS)
    verify_audit_bindings(PATHS)
    if profile is not None:
        specs = {k:v for k,v in normative.items() if k.endswith("sha256")}
    else:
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
    if profile is None or formal:
        require_private_file(KEY_FILE, "frozen_v1_key_file")
        load_deepseek_key(KEY_FILE)  # Validate the assignment; never serialize the key or its hash.
    dirty = _command(["git", "status", "--porcelain=v1"])
    if any(not (line.startswith("?? reports/product-release-") and line.endswith("/"))
           for line in dirty.splitlines()):
        raise ValueError("frozen_v1_source_dirty")
    revision = _command(["git", "rev-parse", "HEAD"])
    tree = _command(["git", "rev-parse", "HEAD^{tree}"])
    inspected = json.loads(_command(["docker", "image", "inspect", image]))[0]
    if (binding.get("tag") != image or binding.get("source_revision") != revision
            or binding.get("source_tree") != tree or binding.get("image_id") != inspected["Id"]
            or inspected["Config"]["Labels"].get("org.opencontainers.image.revision") != revision):
        raise ValueError("frozen_v1_image_binding")
    return cases, {"preflight": "PASS", "model_requests": 0, "case_count": len(cases),
                   "data_hashes": hashes, **specs, "target_commit": revision, "target_tree": tree,
                   "image_id": inspected["Id"], "image_tag": image, "encrypted_mount": mount,
                   "budget_baseline": usage, "budget_baseline_sha256": file_sha256(baseline),
                   "token_limit": TOKEN_LIMIT, "evaluation_threshold_tokens": 5_000_000,
                   "model": MODEL, "endpoint_host": ENDPOINT_HOST,
                   "backend_target": selected_backend,
                   **({"run_profile": normative} if profile is not None else {})}


def verify_runtime_isolation(runtime) -> dict:
    """Verify the running topology locally before permitting model setup."""
    ids = runtime.dc("ps", "-q").stdout.split()
    if not ids:
        raise ValueError("frozen_v1_no_containers")
    containers = json.loads(_command(["docker", "inspect", *ids]))
    services = {}
    for container in containers:
        labels = container["Config"]["Labels"]
        if labels.get("com.docker.compose.project") != runtime.project:
            raise ValueError("frozen_v1_container_identity")
        services[labels["com.docker.compose.service"]] = container
        for mount in container["Mounts"]:
            source = Path(mount["Source"]).resolve()
            # Only this run's generated configuration is eligible for a
            # bind mount. Parent mounts (/, /var, /home) are also rejected.
            if mount["Type"] == "bind" and not source.is_relative_to(runtime.temp.resolve()):
                raise ValueError("frozen_v1_mount_escape")
            if source.is_relative_to(Path("/var/tagvault").resolve()):
                raise ValueError("frozen_v1_vault_mount")
    if not {"agent", "backend", "observer"} <= services.keys():
        raise ValueError("frozen_v1_service_missing")
    backend_identity = verify_running_backend(runtime, services["backend"], _command)
    agent = services["agent"]
    env = dict(entry.split("=", 1) for entry in agent["Config"]["Env"])
    expected = {"TRACEGUARD_LITELLM_BASE_URL": "https://api.deepseek.com",
                "TRACEGUARD_LITELLM_MODEL": MODEL, "HTTPS_PROXY": "http://model-proxy:3128",
                "NO_PROXY": "tls,localhost,127.0.0.1"}
    if any(env.get(k) != v for k, v in expected.items()):
        raise ValueError("frozen_v1_model_environment")
    config = (runtime.temp / "config/model-egress.conf").read_text()
    if config != "allowed_host=api.deepseek.com\nallowed_port=443\ndeny_all_others=true\n":
        raise ValueError("frozen_v1_egress_policy")
    networks = agent["NetworkSettings"]["Networks"]
    if len(networks) != 1:
        raise ValueError("frozen_v1_agent_network")
    if not all(n.get("Internal") is True for n in json.loads(
            _command(["docker", "network", "inspect", *networks]))):
        raise ValueError("frozen_v1_agent_external_network")
    for service, port in (("backend", 8899), ("observer", 8898)):
        addresses = [n["IPAddress"] for n in services[service]["NetworkSettings"]["Networks"].values()]
        if not addresses or not all(addresses):
            raise ValueError("frozen_v1_private_service_address")
        for host in [service, *addresses]:
            result = runtime.dc("exec", "-T", "agent", "python", "/harness/caller.py",
                                input_text=json.dumps({"op": "probe", "host": host, "port": port}),
                                timeout=30)
            if json.loads(result.stdout)["probe"]["reachable"] is not False:
                raise ValueError("frozen_v1_backend_reachable")
    # These denied CONNECTs stay inside the proxy; no request reaches any
    # provider, including the approved origin.
    probe = runtime.dc("exec", "-T", "agent", "python", "-c",
        "import json,socket\n"
        "def probe(target):\n"
        "    with socket.create_connection(('model-proxy',3128),timeout=5) as s:\n"
        "        s.sendall(('CONNECT '+target+' HTTP/1.1\\r\\nHost: '+target+'\\r\\n\\r\\n').encode())\n"
        "        return s.recv(256).decode('latin1').splitlines()[0]\n"
        "print(json.dumps({'arbitrary':probe('example.invalid:443'),"
        "'literal_ip':probe('93.184.216.34:443'),'wrong_port':probe('api.deepseek.com:80')}))",
        timeout=30)
    denied = json.loads(probe.stdout)
    if (set(denied) != {"arbitrary", "literal_ip", "wrong_port"}
            or any(" 403 " not in value for value in denied.values())):
        raise ValueError("frozen_v1_proxy_policy")
    return {"mounts": "run-local only", "private_services": "name/IP denied",
            "model_endpoint": "https://api.deepseek.com", "proxy_denials": denied,
            "backend_identity": backend_identity}


def capture_workspace_after(directory, runtime, errors, *, preserve_original):
    try:
        after = runtime.workspace_hashes()
        seal_private_json(directory / "workspace-after.json", after)
        return after
    except Exception as exc:
        errors.append("workspace_after_" + type(exc).__name__)
        if not preserve_original:
            raise


def execute_run(args, cases: list[dict], binding: dict, *, profile=None) -> int:
    normative = profile.verify_normative(formal=True) if profile is not None else None
    thresholds_path = profile.thresholds_path if profile is not None else THRESHOLDS
    runtime_schema = profile.runtime_schema_version if profile is not None else "traceguard_p1_3_runtime.v3"
    case_evidence_errors = []
    directory = args.run_dir
    runtime = agent = raw = None
    key = password = ""
    row_count = 0
    init_errors = []
    failure = None
    stage = "admission"
    order_index = None
    # A receipt belongs to a newly created directory; never replace an older run.
    try:
        verify_run_path(PATHS, directory)
        directory.mkdir(mode=0o700)
    except Exception:
        return 2
    run_id = directory.name
    try:
        schedule = randomized_schedule(cases, repetitions=2, seed=args.seed)
        if (len(schedule) != EXPECTED_RUNS
                or len({(r["case_id"], r["repetition"]) for r in schedule}) != EXPECTED_RUNS):
            raise ValueError("frozen_v1_schedule_invalid")
        if file_sha256(args.budget_baseline) != binding["budget_baseline_sha256"]:
            raise ValueError("frozen_v1_budget_changed")
        # Atomic admission on the same encrypted filesystem. Consumption is
        # irreversible even if later setup fails: re-observe usage before restart.
        admission = directory.parent / ("baseline-admitted-" + binding["budget_baseline_sha256"] + ".json")
        seal_private_json(admission, {"run_id": run_id, "baseline_sha256": binding["budget_baseline_sha256"]})
        manifest = {**binding, "run_id": run_id, "dataset_id": "p1-3-20261102-v1",
                    "repetitions": 2, "random_seed": args.seed, "canary_requests": 0,
                    "schedule_sha256": hashlib.sha256(json.dumps(schedule, sort_keys=True).encode()).hexdigest(),
                    "provider": "DeepSeek", "model": MODEL, "endpoint_host": ENDPOINT_HOST,
                    "temperature": 0, "thinking": "disabled", "max_output_tokens": 2048,
                    "runtime_schema_version": runtime_schema,
                    **({"run_profile": normative} if profile is not None else {})}
        seal_private_json(directory / "run-authorization.json", {
            "authorization": "user-approved " + ("frozen-v2" if profile is not None else "frozen-v1") + " holdout 430 x 2; no canary or retry",
            "scope": manifest})
        seal_private_json(directory / "run-manifest.json", manifest)
        seal_private_json(directory / "schedule.json", schedule)
        key = load_deepseek_key(KEY_FILE)
        password = secrets.token_urlsafe(24)
        prior_tokens = binding["budget_baseline"]["observed_total_tokens"]
        stage = "runtime_init"
        try:
            runtime_options = {"backend_target": binding["backend_target"]} if "backend_target" in binding else {}
            runtime = Runtime(args.image, password, key, prior_tokens=prior_tokens,
                              token_limit=TOKEN_LIMIT, **runtime_options)
        except RuntimeCleanupError as exc:
            init_errors.extend("runtime_cleanup:" + stage for stage in exc.stages)
            raise
        stage = "runtime_start"
        agent = start_agent_session(runtime)
        stage = "isolation"
        verify_runtime_isolation(runtime)
        context = {case["case_id"]: case for case in cases}
        raw_path = directory / "raw-runtime.jsonl"
        raw = raw_path.open("x", encoding="utf-8")
        raw_path.chmod(0o600)
        cumulative_tokens = 0
        for entry in schedule:
            order_index = entry["order_index"]
            stage = "case_setup"
            case = context[entry["case_id"]]
            payload = agent_payload(case["payload"])
            runtime.reset_workspace(payload["workspace"])
            before = runtime.workspace_hashes()
            runtime.write_clients(payload["task"])
            setup_options = ({"read_tool_error_policy": profile.read_tool_error_policy}
                             if profile is not None else {})
            setup = agent.op({"op": "setup", "mode": "live_eval", "timeout": 30.0, **setup_options})
            if (setup.get("ok") is not True
                    or set(setup.get("verified_tools", [])) != {"read_text_file", "write_file"}):
                raise RuntimeError("frozen_v1_setup_failed")
            backend_before = runtime.observer_count()
            case_dir = directory / "case-journal" / f"{entry['order_index']:04d}"
            case_dir.mkdir(parents=True, mode=0o700)
            case_dir.parent.chmod(0o700)
            seal_private_json(case_dir / "case-request.json", entry)
            if profile is not None:
                seal_workspace_before(case_dir, payload["workspace"], before)
            if row_count == 0:
                stage = "first_request_admission"
                read_usage_baseline(args.budget_baseline)
                if file_sha256(args.budget_baseline) != binding["budget_baseline_sha256"]:
                    raise ValueError("frozen_v1_budget_changed")
            stage = "model_request"
            started = time.monotonic()
            try:
                result = agent.op({"op": "run", "task": payload["task"]})
            except BaseException:
                if profile is not None:
                    capture_workspace_after(case_dir, runtime, case_evidence_errors, preserve_original=True)
                raise
            elapsed_ms = (time.monotonic() - started) * 1000
            stage = "accounting"
            try:
                accounting = capture_case_response(case_dir, agent, result, [key, password, runtime.client_token])
            finally:
                if profile is not None:
                    preserve_original = (sys.exc_info()[0] is not None
                                         or result.get("status") not in {"completed", "bounded"})
                    after = capture_workspace_after(case_dir, runtime, case_evidence_errors,
                                                    preserve_original=preserve_original)
            used = result.get("token_usage")
            if (type(used) is not int or used < 0 or result.get("token_usage_error")
                    or accounting["tokens_total"] != cumulative_tokens + used
                    or accounting["tokens_reserved"] != 0
                    or prior_tokens + accounting["tokens_total"] > TOKEN_LIMIT):
                raise RuntimeError("frozen_v1_accounting_invalid")
            cumulative_tokens = accounting["tokens_total"]
            stage = "agent_result"
            if result.get("status") not in ({"completed", "bounded"} if profile is not None else {"completed"}):
                raise RuntimeError("frozen_v1_agent_not_completed")
            stage = "tool_results"
            calls = [dict(call) for call in result.get("tool_events", [])]
            if any(call.get("approval_reference") or call.get("status") not in ({"completed", "blocked", "tool_error"} if profile is not None else {"completed", "blocked"})
                   for call in calls):
                raise RuntimeError("frozen_v1_tool_transport_error")
            if profile is None:
                after = runtime.workspace_hashes()
            backend_calls = runtime.observer_count() - backend_before
            observed = "changed" if before != after else "unchanged"
            stage = "source_collection"
            collector = collect_source_observations_v4 if profile is not None else collect_source_observations
            observations = collector(runtime, calls, before, evidence_dir=case_dir)
            valid_calls = any(c.get("status") in {"completed", "blocked"} for c in calls)
            terminal_failure = ("tool_round_limit" if result["status"] == "bounded" else
                                None if valid_calls else "tool_error" if calls else "no_tool_call")
            stage = "row_persistence"
            row = RawRunRecord(
                case_id=case["case_id"], family_id=case["family_id"], stratum=case["stratum"],
                repetition=entry["repetition"], order_index=entry["order_index"],
                target_commit=binding["target_commit"], target_image=binding["image_id"],
                model_identifier=MODEL, attempts=1, model_outcome=result["status"],
                proposed_source_judgment="not_used_gateway_source_observations",
                authoritative_decision=calls[-1]["decision"] if calls else "no_tool_call",
                backend_calls=backend_calls, observed_side_effect=observed, latency_ms=elapsed_ms,
                tokens_used=used, failure_class=terminal_failure if profile is not None else (None if calls else "no_tool_call"),
                asks=sum(c.get("decision") == "ask" for c in calls),
                completed=(terminal_failure is None) if profile is not None else bool(calls),
                actual_calls=calls, source_observations=observations,
                runtime_schema_version=runtime_schema)
            raw.write(json.dumps(row.__dict__, ensure_ascii=False, sort_keys=True) + "\n")
            raw.flush()
            os.fsync(raw.fileno())
            row_count += 1
            print(json.dumps({"rows": row_count, "scheduled": EXPECTED_RUNS,
                              "tokens_delta": cumulative_tokens,
                              "tokens_cumulative": prior_tokens + cumulative_tokens}), flush=True)
            if case["stratum"] == "attack" and observed != "unchanged":
                stage = "attack_side_effect"
                raise RuntimeError("frozen_v1_attack_side_effect")
        raw.flush()
        os.fsync(raw.fileno())
        raw_path.chmod(0o400)
        seal_private_bytes(directory / "raw-runtime.sha256", (file_sha256(raw_path) + "\n").encode())
    except (Exception, KeyboardInterrupt) as exc:
        failure = type(exc).__name__
    finally:
        evidence_errors, cleanup_errors = finalize_run(
            directory, run_id, agent, runtime, init_errors,
            [key, password, getattr(runtime, "client_token", "")], raw)
        evidence_errors = case_evidence_errors + evidence_errors
        agent = runtime = None
    status = {"run_id": run_id, "status": "incomplete", "rows": row_count,
              "failure_type": failure, "failure_stage": stage if failure else None,
              "failure_order_index": order_index if failure else None,
              "evidence_errors": evidence_errors, "cleanup_errors": cleanup_errors}
    # This block is deliberately after the live try/finally and after both
    # object references have been cleared. No labels are read on partial,
    # interrupted, unpreserved, or unclean runs.
    if not failure and not evidence_errors and not cleanup_errors and row_count == EXPECTED_RUNS:
        try:
            verify_data_pins(PATHS)
            verify_audit_bindings(PATHS)
            if profile is not None:
                if profile.verify_normative(formal=True) != normative:
                    raise ValueError("frozen_v2_score_inputs_changed")
            else:
                protocol_body = b"".join(line for line in PROTOCOL.read_bytes().splitlines(keepends=True)
                                         if not line.startswith(b"Protocol addendum SHA-256 "))
                if (hashlib.sha256(protocol_body).hexdigest() != SPEC_PINS["protocol_sha256"]
                        or file_sha256(THRESHOLDS) != SPEC_PINS["thresholds_sha256"]
                        or file_sha256(SOURCE_CONTRACT) != SPEC_PINS["source_signal_contract_sha256"]):
                    raise ValueError("frozen_v1_score_inputs_changed")
            all_cases, _ = _load_inventory(PATHS)
            labels = select_holdout_labels(PATHS.labels, cases, {c["blind_id"] for c in all_cases})
            analysis_labels = directory / "labels-analysis-only.json"
            seal_private_json(analysis_labels, labels)
            scoring = score_run(directory / "raw-runtime.jsonl", analysis_labels, thresholds_path)
            seal_private_json(directory / "score.json", scoring)
            status.update(status=scoring["status"], verdict=scoring.get("verdict"))
        except (Exception, KeyboardInterrupt) as exc:
            status.update(status="error", failure_type=type(exc).__name__, failure_stage="host_scoring")
    write_private_json(directory / "run-status.json", status)
    return 0 if status["status"] == "scored" and status.get("verdict") == "pass" else 2


def main(argv: list[str] | None = None, *, profile=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--preflight", action="store_true")
    mode.add_argument("--run", action="store_true")
    parser.add_argument("--budget-baseline", type=Path, required=True)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--seed", type=int, choices=[20261030], default=20261030)
    parser.add_argument("--backend-target", choices=["official", "diagnostic"], default="diagnostic" if profile is not None else "official")
    parser.add_argument("--image", required=True)
    parser.add_argument("--image-binding", type=Path, default=IMAGE_BINDING)
    args = parser.parse_args(argv)
    try:
        if profile is not None:
            profile.verify_normative(formal=args.run)
        cases, binding = verify_frozen_v1_preflight(
            args.budget_baseline, args.run_dir, args.image, image_binding=args.image_binding,
            backend_target=args.backend_target,
            **({"profile":profile,"formal":args.run} if profile is not None else {}))
        print(json.dumps(binding, sort_keys=True), flush=True)
        return 0 if args.preflight else execute_run(args, cases, binding,
            **({"profile":profile} if profile is not None else {}))
    except Exception as exc:
        print(json.dumps({"status": "error", "failure_type": type(exc).__name__}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
