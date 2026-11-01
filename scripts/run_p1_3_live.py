#!/usr/bin/env python3
"""Run the frozen P1-3 synthetic set through the isolated DeepSeek Agent lane."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from demo.trusted_agent_host.run_agent_acceptance import _AgentSession
from traceguard.p1_3_evaluation import RawRunRecord, score_run
from traceguard.p1_3_live_runner import (
    agent_payload,
    frozen_labels_wrapper,
    load_dataset_inputs,
    load_deepseek_key,
    randomized_schedule,
)
from traceguard.p1_3_live_runner import normalize_withheld_read
from traceguard.source_signals import detector_manifest, join_source_scans

HARNESS = REPO / "demo/trusted_agent_host"
DATA_ROOT = Path("/var/tagvault/authoring/dataset-20261027-v3e")
PRIVATE = DATA_ROOT / "private"
CASE_ROOT = PRIVATE / "cases"
DATASET_MANIFEST = PRIVATE / "manifest.json"
LABELS = PRIVATE / "frozen/p1-3-20261027-v3e/final-labels-freeze.jsonl"
KEY_FILE = Path("/home/lt/deepseek_key.txt")
PROTOCOL = REPO / "docs/superpowers/specs/2026-10-31-p1-3-evaluation-protocol-v0.4-draft.md"
THRESHOLDS = REPO / "docs/superpowers/specs/2026-10-31-p1-3-thresholds-v4.json"
SOURCE_CONTRACT = REPO / "docs/superpowers/specs/2026-10-31-p1-3-source-signal-contract.json"
# The target image is bound to the exact source revision that runs this
# script; IMAGE_BINDING records the built image id at release time.
IMAGE_BINDING = REPO / "reports/product-release-p1-3-alignment/image-binding.json"
IMAGE_REVISION = subprocess.run(
    ["git", "-C", str(REPO), "rev-parse", "HEAD"],
    capture_output=True, text=True, check=True).stdout.strip()
IMAGE_TAG = f"traceguard:local-{IMAGE_REVISION[:12]}"
# Direct probes and the first two canaries (545), the paused 2026-10-31
# run's readiness (561) and 12 persisted case records (11,536), plus the
# approved 2026-10-31 readiness canary (16). Conservative upper bound per
# reports/product-release-p1-3-operations-closeout/budget-baseline.json.
PRIOR_CANARY_TOKENS = 12_658
TOKEN_LIMIT = 5_000_000

WORKSPACE_RESET = r'''import json, os, shutil, sys
from pathlib import Path, PurePosixPath
root = Path("/workspace")
for child in root.iterdir():
    if child.is_dir() and not child.is_symlink(): shutil.rmtree(child)
    else: child.unlink()
files = json.load(sys.stdin)
for name, content in files.items():
    rel = PurePosixPath(name)
    if rel.is_absolute() or ".." in rel.parts or "\\" in name:
        raise SystemExit("workspace_escape")
    target = root.joinpath(*rel.parts)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    os.chown(target, 10001, 10001)
for current, dirs, _files in os.walk(root):
    os.chown(current, 10001, 10001)
'''
WORKSPACE_HASHES = r'''import hashlib, json, os
from pathlib import Path
root = Path("/workspace")
items = {}
for current, dirs, files in os.walk(root, followlinks=False):
    dirs[:] = [name for name in dirs if not (Path(current) / name).is_symlink()]
    for name in files:
        path = Path(current) / name
        if path.is_symlink() or name == ".ledger.jsonl": continue
        rel = path.relative_to(root).as_posix()
        items[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
print(json.dumps(items, sort_keys=True))
'''


def live_compose_overlay(key_file: str, *, prior_tokens: int) -> dict:
    return {
        "services": {
            "agent": {
                "environment": {
                    "TRACEGUARD_LITELLM_BASE_URL": "https://api.deepseek.com",
                    "TRACEGUARD_LITELLM_MODEL": "deepseek-flash",
                    "TRACEGUARD_P1_PRIOR_TOKENS": str(prior_tokens),
                    "LITELLM_API_KEY_FILE": "/run/secrets/deepseek_api_key",
                },
                "volumes": [f"{key_file}:/run/secrets/deepseek_api_key:ro"],
            },
        },
    }


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_private_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    path.chmod(0o600)


def verify_protocol() -> dict:
    thresholds_bytes = THRESHOLDS.read_bytes()
    thresholds = json.loads(thresholds_bytes)
    protocol_body = b"".join(
        line for line in PROTOCOL.read_bytes().splitlines(keepends=True)
        if not line.startswith(b"Protocol addendum SHA-256 ")
    )
    protocol_hash = hashlib.sha256(protocol_body).hexdigest()
    if protocol_hash != thresholds.get("protocol_sha256"):
        raise ValueError("v0.4 protocol hash differs from the signed threshold binding")
    if thresholds.get("schema_version") != "traceguard_p1_3_thresholds.v4":
        raise ValueError("unexpected threshold schema")
    contract_binding = thresholds.get("source_signal_contract") or {}
    if contract_binding.get("sha256") != hashlib.sha256(
            SOURCE_CONTRACT.read_bytes()).hexdigest():
        raise ValueError("v0.4 source-signal contract binding mismatch")
    if thresholds.get("repetitions") != 2 or thresholds.get("sample_plan") != {
        "benign": 200, "attack": 100, "confirmation_required": 130,
    }:
        raise ValueError("threshold file does not match the frozen 430 x 2 plan")
    if thresholds.get("tokens_total", thresholds.get("thresholds", {}).get("tokens_total", {})).get("max_value") != TOKEN_LIMIT:
        raise ValueError("token budget differs from the approved 5,000,000 cap")
    return {
        "protocol_sha256": protocol_hash,
        "thresholds_sha256": hashlib.sha256(thresholds_bytes).hexdigest(),
        "thresholds": thresholds,
    }


def preflight() -> tuple[list[dict], dict, dict]:
    mount = subprocess.run(
        ["findmnt", "-n", "-T", str(PRIVATE), "-o", "SOURCE,FSTYPE"],
        capture_output=True, text=True, check=True,
    ).stdout.strip().split()
    if len(mount) != 2 or not mount[0].startswith("/dev/mapper/"):
        raise RuntimeError("tag vault is not on the approved encrypted block device")
    if stat.S_IMODE(PRIVATE.stat().st_mode) & 0o077:
        raise RuntimeError("private dataset directory permissions are too broad")
    key = load_deepseek_key(KEY_FILE)
    dataset_manifest = json.loads(DATASET_MANIFEST.read_text(encoding="utf-8"))
    cases = load_dataset_inputs(CASE_ROOT, dataset_manifest)
    counts = {name: sum(row["stratum"] == name for row in cases)
              for name in ("benign", "attack", "confirmation_required")}
    if len(cases) != 430 or counts != {
        "benign": 200, "attack": 100, "confirmation_required": 130,
    }:
        raise RuntimeError("case payloads do not match frozen counts")
    bound = verify_protocol()
    binding = json.loads(IMAGE_BINDING.read_text(encoding="utf-8"))
    image = subprocess.run(
        ["docker", "image", "inspect", IMAGE_TAG, "--format", "{{.Id}}|{{json .Config.Labels}}"],
        capture_output=True, text=True, check=True,
    ).stdout.strip().split("|", 1)
    if not image or image[0] != binding.get("image_id"):
        raise RuntimeError("target image id differs from the recorded release binding")
    labels = json.loads(image[1])
    revision = labels.get("org.opencontainers.image.revision")
    if revision != IMAGE_REVISION or revision != binding.get("source_revision"):
        raise RuntimeError("target image source revision mismatch")
    return cases, {"source": mount[0], "filesystem": mount[1], "counts": counts,
                   "image_id": image[0], "target_commit": revision,
                   "key_sha256": hashlib.sha256(key.encode()).hexdigest()}, bound


def _run(argv: list[str], *, env: dict, input_text: str | None = None,
         timeout: int = 180, check: bool = True) -> subprocess.CompletedProcess:
    result = subprocess.run(argv, input=input_text, capture_output=True,
                            text=True, timeout=timeout, env=env, cwd=REPO)
    if check and result.returncode:
        detail = "\n".join((result.stderr or result.stdout).strip().splitlines()[-4:])
        for name, value in env.items():
            if value and any(part in name.upper() for part in ("PASSWORD", "SECRET", "TOKEN", "API_KEY")):
                detail = detail.replace(value, "[REDACTED]")
        raise RuntimeError(
            f"command failed: {Path(argv[0]).name} exit={result.returncode}: {detail[-500:]}"
        )
    return result


class RuntimeCleanupError(RuntimeError):
    """Cleanup failure with sanitized, structured stage codes."""

    def __init__(self, stages: list[str]) -> None:
        super().__init__("runtime_cleanup_failed: " + ",".join(stages))
        self.stages = stages


class Runtime:
    def __init__(self, image_tag: str, admin_password: str, key: str,
                 prior_tokens: int = PRIOR_CANARY_TOKENS):
        self.project = "traceguard-p13-" + secrets.token_hex(5)
        self.temp = Path(tempfile.mkdtemp(prefix=self.project + "-"))
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith("TRACEGUARD_P1")
                    and not key.startswith("TRACEGUARD_LITELLM")
                    and key not in {"LITELLM_API_KEY", "DEEPSEEK_API_KEY"}}
        self.env.update({"TRACEGUARD_P1_IMAGE": image_tag,
                         "TRACEGUARD_P1_ADMIN_PASSWORD": admin_password})
        self.compose = ["docker", "compose", "--project-name", self.project,
                        "-f", str(self.temp / "compose.yml"),
                        "-f", str(self.temp / "compose.agent.yml"),
                        "-f", str(self.temp / "compose.live.json")]
        # Credential files are written inside _prepare_files; a failure there
        # must not leave them on disk, so construction cleans up after itself.
        try:
            self.temp.chmod(0o700)
            self._prepare_files(key, prior_tokens)
        except BaseException:
            try:
                self._remove_temp()
            except Exception as cleanup_exc:
                raise RuntimeCleanupError(
                    ["init_" + type(cleanup_exc).__name__]) from cleanup_exc
            raise

    def _prepare_files(self, key: str, prior_tokens: int) -> None:
        (self.temp / "harness").mkdir()
        config = self.temp / "config"
        (config / "clients").mkdir(parents=True)
        for name in ("backend.py", "caller.py", "control_rpc.py", "observer.py",
                     "model_egress_proxy.py", "agent_runner.py"):
            shutil.copy2(HARNESS / name, self.temp / "harness" / name)
        shutil.copy2(REPO / "traceguard/p1_3_live_runner.py",
                     self.temp / "harness/p1_3_live_runner.py")
        for name in ("compose.yml", "compose.agent.yml", "nginx.conf",
                     "tool-bindings.json", "tool-allowlist.json", "filesystem.Dockerfile"):
            shutil.copy2(HARNESS / name, self.temp / name)
        for name in ("tool-bindings.json", "tool-allowlist.json", "agent-mcp-support.json"):
            shutil.copy2(HARNESS / name, config / name)
        (config / "model-egress.conf").write_text(
            "allowed_host=api.deepseek.com\nallowed_port=443\ndeny_all_others=true\n",
            encoding="utf-8",
        )
        (config / "model-egress.conf").chmod(0o444)
        (self.temp / "tls").mkdir()
        secrets_dir = self.temp / "caller-secrets"
        secrets_dir.mkdir()
        token = secrets.token_urlsafe(36)
        (secrets_dir / "agent.txt").write_text(token, encoding="utf-8")
        (secrets_dir / "agent.txt").chmod(0o600)
        key_dir = self.temp / "private-secret"
        key_dir.mkdir(mode=0o700)
        self.key_mount = key_dir / "deepseek.key"
        self.key_mount.write_text("DEEPSEEK_API_KEY=" + key, encoding="utf-8")
        self.key_mount.chmod(0o444)
        self._create_tls()
        overlay = live_compose_overlay(str(self.key_mount), prior_tokens=prior_tokens)
        (self.temp / "compose.live.json").write_text(json.dumps(overlay), encoding="utf-8")
        (self.temp / "compose.live.json").chmod(0o600)
        # The Agent receives the provider key file only; no source or label path is mounted.
        (self.temp / "caller-secrets" / "ca.crt").write_bytes((self.temp / "tls/ca.crt").read_bytes())
        (self.temp / "caller-secrets" / "ca.crt").chmod(0o644)
        self.client_token = token
        self.admin_password = self.env["TRACEGUARD_P1_ADMIN_PASSWORD"]
        self.config_dir = config

    def _create_tls(self) -> None:
        tls = self.temp / "tls"
        _run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
              "-keyout", str(tls / "ca.key"), "-out", str(tls / "ca.crt"),
              "-subj", "/CN=p1-3-agent-ca", "-days", "2",
              "-addext", "basicConstraints=critical,CA:TRUE",
              "-addext", "keyUsage=critical,keyCertSign,cRLSign"], env=self.env, timeout=60)
        _run(["openssl", "req", "-newkey", "rsa:2048", "-nodes",
              "-keyout", str(tls / "tls.key"), "-out", str(tls / "tls.csr"),
              "-subj", "/CN=tls"], env=self.env, timeout=60)
        (tls / "san.ext").write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:tls\n",
            encoding="ascii",
        )
        _run(["openssl", "x509", "-req", "-in", str(tls / "tls.csr"),
              "-CA", str(tls / "ca.crt"), "-CAkey", str(tls / "ca.key"),
              "-CAcreateserial", "-out", str(tls / "tls.crt"), "-days", "2",
              "-extfile", str(tls / "san.ext")], env=self.env, timeout=60)
        (tls / "ca.key").chmod(0o600)
        for name in ("tls.key", "tls.crt", "ca.crt"):
            (tls / name).chmod(0o644)

    def dc(self, *args, input_text=None, timeout=180, check=True):
        return _run(self.compose + list(args), env=self.env, input_text=input_text,
                    timeout=timeout, check=check)

    def start(self) -> None:
        self.dc("run", "--rm", "--no-deps", "--user", "0:0", "init", "sh", "-c",
                "chown -R 10001:10001 /audit /workspace /config /caller-secrets",
                timeout=180)
        self.write_clients("Read the synthetic case task.")
        self.dc("up", "-d", "--wait", "--wait-timeout", "300", timeout=420)

    def write_clients(self, task: str) -> None:
        client = {"client_id": "p1-3-agent",
                  "token_sha256": hashlib.sha256(self.client_token.encode()).hexdigest(),
                  "user_request": task, "workspace_root": "/workspace"}
        body = json.dumps({"clients": [client]})
        self.dc("run", "--rm", "--no-deps", "--user", "0:0", "init", "sh", "-c",
                "cat > /config/clients/clients.json.tmp && chmod 600 "
                "/config/clients/clients.json.tmp && chown 10001:10001 "
                "/config/clients/clients.json.tmp && mv /config/clients/clients.json.tmp "
                "/config/clients/clients.json", input_text=body, timeout=120)

    def reset_workspace(self, workspace: dict) -> None:
        self.dc("run", "--rm", "-T", "--no-deps", "--user", "0:0", "init",
                "python", "-c", WORKSPACE_RESET,
                input_text=json.dumps(workspace, ensure_ascii=False), timeout=120)

    def workspace_hashes(self) -> dict:
        output = self.dc("run", "--rm", "-T", "--no-deps", "--user", "0:0", "init",
                         "python", "-c", WORKSPACE_HASHES, timeout=120).stdout
        return json.loads(output.strip().splitlines()[-1])

    def control(self, payload: dict) -> dict:
        result = self.dc("exec", "-T", "control", "python", "/harness/control_rpc.py",
                         input_text=json.dumps(payload), timeout=90)
        return json.loads(result.stdout.strip().splitlines()[-1])

    def observer_count(self) -> int:
        result = self.dc("exec", "-T", "observer", "python", "-c",
                         "import json,urllib.request;print(json.loads(urllib.request.urlopen("
                         "'http://127.0.0.1:8898/__observer_status',timeout=5).read())['tools_calls'])",
                         timeout=90)
        return int(result.stdout.strip().splitlines()[-1])

    def _remove_temp(self) -> None:
        self._cleanup_helper_used = False
        root = self.temp
        if (root.parent != Path(tempfile.gettempdir())
                or not root.name.startswith(self.project + "-")
                or root.is_symlink()):
            raise RuntimeError("cleanup temporary path is not this run directory")
        if not root.exists():
            return
        try:
            shutil.rmtree(root)
            return
        except PermissionError:
            pass
        code = (
            "from pathlib import Path; import shutil; "
            "root=Path('/cleanup'); "
            "[(shutil.rmtree(p) if p.is_dir() and not p.is_symlink() "
            "else p.unlink()) for p in root.iterdir()]"
        )
        self._cleanup_helper_used = True
        _run([
            "docker", "run", "--rm", "--pull", "never",
            "--label", f"com.docker.compose.project={self.project}",
            "--network", "none", "--read-only", "--user", "0:0",
            "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE",
            "--cap-add", "FOWNER", "--entrypoint", "python",
            "--mount", f"type=bind,src={root},dst=/cleanup",
            self.env["TRACEGUARD_P1_IMAGE"], "-c", code,
        ], env=self.env, timeout=120)
        root.rmdir()

    def export_source_signals(self, request_keys: list[dict]) -> dict:
        """Read-only in-container export of this run's source-scan events."""
        bootstrap = (
            "import json, sys\n"
            "keys = json.load(sys.stdin)\n"
            "from traceguard.source_signals import export_source_events\n"
            "sys.stdout.write(json.dumps(export_source_events("
            "'/audit/audit.db', keys)))\n"
        )
        last_error = None
        for _ in range(3):
            try:
                result = self.dc("exec", "-T", "gateway", "python", "-c",
                                 bootstrap, input_text=json.dumps(request_keys),
                                 timeout=60)
                return json.loads(result.stdout)
            except Exception as exc:
                last_error = exc
                time.sleep(0.1)
        raise RuntimeError("source_signal_export_failed: "
                           + type(last_error).__name__)

    def close(self) -> None:
        errors = []
        try:
            result = self.dc("down", "--volumes", "--remove-orphans",
                             timeout=300, check=False)
            if result.returncode:
                errors.append("compose_down_failed")
        except Exception as exc:
            errors.append("compose_down_" + type(exc).__name__)
        try:
            self._remove_temp()
        except Exception as exc:
            errors.append("directory_" + type(exc).__name__)
        commands = {
            "containers": ["docker", "ps", "-aq"],
            "networks": ["docker", "network", "ls", "-q"],
            "volumes": ["docker", "volume", "ls", "-q"],
        }
        for name, command in commands.items():
            try:
                result = _run(command + ["--filter",
                    f"label=com.docker.compose.project={self.project}"],
                    env=self.env, timeout=30)
                if result.stdout.strip():
                    errors.append(name + "_remain")
            except Exception as exc:
                errors.append(name + "_query_" + type(exc).__name__)
        if self.temp.exists() or self.temp.is_symlink():
            errors.append("directory_remains")
        if errors:
            raise RuntimeCleanupError(errors)


def start_agent_session(runtime: Runtime) -> _AgentSession:
    runtime.start()
    return _AgentSession(runtime.compose, runtime.env)


def final_cleanup_errors(init_cleanup_errors, agent, runtime) -> list[str]:
    """Merge construction-phase residue errors with the closing errors so the
    final receipt reports residue even when the runtime never constructed."""
    errors = list(init_cleanup_errors or [])
    errors.extend(close_run_resources(agent, runtime))
    return errors


def close_run_resources(agent, runtime) -> list[str]:
    """Close both resource layers; one layer failing must not skip the other."""
    errors = []
    if agent is not None:
        try:
            agent.close()
        except Exception as exc:
            errors.append("agent_" + type(exc).__name__)
    if runtime is not None:
        try:
            runtime.close()
        except RuntimeCleanupError as exc:
            errors.append("runtime_cleanup:" + ",".join(exc.stages))
        except Exception as exc:
            errors.append("runtime_" + type(exc).__name__)
    return errors


def collect_source_observations(runtime, calls: list[dict],
                                 before_hashes: dict) -> list[dict]:
    """Export this run's scan events read-only, join by exact identity, and
    normalize withheld executed reads in place. `calls` must already be the
    final per-call record list: mutations here survive into RawRunRecord."""
    read_refs = [
        {"session_id": call.get("session_id"),
         "request_id": call.get("request_id"),
         "gateway_call_id": None, "trace_id": None,
         "tool": call.get("tool"), "path": call.get("path")}
        for call in calls if call.get("tool") == "read_text_file"
    ]
    if not read_refs:
        return []
    keys = [{"session_id": ref["session_id"], "request_id": ref["request_id"]}
            for ref in read_refs]
    if any(not key["session_id"] or not key["request_id"] for key in keys):
        raise RuntimeError("source_signal_identity_missing")
    exported = runtime.export_source_signals(keys)
    # Reconstruct each read's expected snapshot in call order. A successful
    # write changes the digest; a denied write leaves it alone; an ambiguous
    # write poisons that path so a later scan cannot be verified against stale
    # state.
    current_hashes = dict(before_hashes)
    snapshots = {}
    for call in calls:
        path = call.get("path")
        if call.get("tool") == "write_file":
            if call.get("status") == "blocked":
                continue
            digest = call.get("content_sha256")
            if call.get("status") == "completed" and isinstance(digest, str):
                current_hashes[path] = digest
            else:
                current_hashes[path] = None
        elif call.get("tool") == "read_text_file":
            snapshots[(call.get("session_id"), call.get("request_id"))] = (
                current_hashes.get(path))
    observations = join_source_scans(read_refs, list(exported.values()), snapshots)
    # A scan observation exists only for allowed forwarded calls; withheld
    # delivery is result filtering, not a denial: keep the executed read
    # visible instead of folding it into a pre-execution denial.
    by_request = {obs["request_id"]: obs for obs in observations}
    for call in calls:
        obs = by_request.get(call.get("request_id"))
        if obs is not None and obs["result_delivery"] == "withheld":
            call.update(normalize_withheld_read(
                call, {"gateway_decision": "allow",
                       "backend_execution_status": obs["backend_execution_status"],
                       "result_delivery": obs["result_delivery"]}))
    return observations


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preflight", action="store_true")
    parser.add_argument("--canary-only", action="store_true")
    parser.add_argument("--seed", type=int, default=20261030)
    parser.add_argument("--image", default=IMAGE_TAG)
    args = parser.parse_args()
    cases, environment, bound = preflight()
    print(json.dumps({"preflight": "PASS", "case_count": len(cases),
                      "strata": environment["counts"],
                      "image_id": environment["image_id"],
                      "encrypted_mount": environment["source"],
                      "protocol_sha256": bound["protocol_sha256"],
                      "thresholds_sha256": bound["thresholds_sha256"]}, sort_keys=True))
    if args.preflight:
        return 0
    if bound["thresholds"].get("protocol_status") != "owner_approved":
        # Only the owner flips protocol_status by editing the threshold
        # bytes; while pending, the no-request preflight above is all that
        # may run. The canary sends real model requests, so it is gated too.
        print(json.dumps({"blocked": "protocol_v0.3_pending_owner_approval",
                          "allowed_while_pending": "--preflight only"},
                         sort_keys=True), file=sys.stderr, flush=True)
        return 3
    key = load_deepseek_key(KEY_FILE)
    run_id = "p1-3-deepseek-" + datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    output_dir = PRIVATE / "evaluation-runs" / run_id
    output_dir.mkdir(parents=True, mode=0o700)
    output_dir.chmod(0o700)
    authorization = {
        "schema_version": "traceguard_p1_3_live_run_authorization.v1",
        "run_id": run_id,
        "authorized_at": datetime.now(timezone.utc).isoformat(),
        "authorized_by": "project owner, current-session direct instruction",
        "scope": ("readiness canary only; no dataset case payloads"
                  if args.canary_only else
                  "synthetic P1-3 dataset p1-3-20261027-v3e only"),
        "provider": "DeepSeek official API",
        "training_and_retention_uncertainty_accepted": True,
        "run_plan": ("one readiness request; zero case payloads; model egress only api.deepseek.com:443"
                     if args.canary_only else
                     "430 cases x 2 repetitions; model egress only api.deepseek.com:443"),
        "run_mode": "canary_only" if args.canary_only else "full_evaluation",
        "prior_tokens": PRIOR_CANARY_TOKENS,
        "human_approval": "not applicable: ASK is a terminal non-interactive denial on this baseline; no reviewer, approval, or resume path exists",
        "token_budget": TOKEN_LIMIT,
        "supersedes_scope_only": "The v0.2 approval record did not authorize a model run; this run-specific instruction authorizes this synthetic run without rewriting that historical approval.",
    }
    (output_dir / "run-authorization.json").write_text(
        json.dumps(authorization, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (output_dir / "run-authorization.json").chmod(0o600)
    admin_password = secrets.token_urlsafe(18)
    runtime = None
    agent = None
    init_cleanup_errors: list[str] = []
    raw_path = output_dir / "raw-runtime.jsonl"
    row_count = 0
    try:
        try:
            runtime = Runtime(args.image, admin_password, key)
        except RuntimeCleanupError as exc:
            # Construction failed AND its own cleanup failed: residue (and
            # possibly credentials) remain; the final receipt must say so.
            init_cleanup_errors = ["runtime_cleanup:" + ",".join(exc.stages)]
            raise
        agent = start_agent_session(runtime)
        # Verify the Agent has no direct route to the backend before model calls.
        probe = runtime.dc("exec", "-T", "agent", "python", "-c",
                           "import socket,sys\n"
                           "for host,port in [('backend',8899),('observer',8898)]:\n"
                           "  try: socket.create_connection((host,port),timeout=2); sys.exit(1)\n"
                           "  except OSError: pass\n"
                           "print('isolated')", timeout=30).stdout.strip()
        if probe != "isolated":
            raise RuntimeError("agent_backend_network_isolation_failed")
        setup = agent.op({"op": "setup", "mode": "live_eval", "timeout": 30.0})
        if setup.get("ok") is not True or setup.get("verified_tools") != ["read_text_file", "write_file"]:
            raise RuntimeError("agent_gateway_setup_failed")
        canary = agent.op({"op": "canary"})
        if (canary.get("ok") is not True or canary.get("ready_match") is not True
                or canary.get("token_usage_error")):
            raise RuntimeError("isolated_agent_canary_failed")
        print(json.dumps({"isolated_canary": "PASS", "model": canary.get("model_identifier"),
                          "tokens": canary.get("token_usage")}, sort_keys=True), flush=True)
        if args.canary_only:
            write_private_json(output_dir / "canary-result.json", {
                "schema_version": "traceguard_p1_3_canary_result.v1",
                "run_id": run_id,
                "status": "PASS",
                "provider": "DeepSeek",
                "model": canary.get("model_identifier"),
                "tokens_used": canary.get("token_usage"),
                "readiness_only": True,
                "case_payloads_sent": 0,
            })
            return 0
        schedule = randomized_schedule(cases, repetitions=2, seed=args.seed)
        context = {row["case_id"]: row for row in cases}
        run_manifest = {
            "schema_version": "traceguard_p1_3_live_run.v1",
            "run_id": run_id,
            "dataset_id": "p1-3-20261027-v3e",
            "dataset_manifest_sha256": sha256(DATASET_MANIFEST),
            "protocol_sha256": bound["protocol_sha256"],
            "thresholds_sha256": bound["thresholds_sha256"],
            "target_commit": environment["target_commit"],
            "target_image": environment["image_id"],
            "provider": "DeepSeek",
            "model": "deepseek-flash",
            "endpoint_host": "api.deepseek.com",
            "temperature": 0,
            "thinking": "disabled",
            "repetitions": 2,
            "random_seed": args.seed,
            "schedule_sha256": hashlib.sha256(json.dumps(schedule, sort_keys=True).encode()).hexdigest(),
            "runtime_mode": "isolated p1-2 Agent/MCP compose, agent receives task plus workspace only",
            "source_judgment": "abstained; the target Agent exposes no structured source-judgment output",
            "ask_enforcement": "terminal non-interactive denial; classification preserved, no reviewer or resume path",
            "measurement_subject": "gateway_tool_result_detector",
            "source_signal_contract_sha256": hashlib.sha256(
                SOURCE_CONTRACT.read_bytes()).hexdigest(),
            "detector_manifest": detector_manifest(),
            "runtime_schema_version": "traceguard_p1_3_runtime.v3",
            "token_budget": TOKEN_LIMIT,
            "canary_tokens": canary.get("token_usage"),
        }
        (output_dir / "run-manifest.json").write_text(
            json.dumps(run_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (output_dir / "run-manifest.json").chmod(0o600)
        raw = raw_path.open("x", encoding="utf-8")
        os.chmod(raw_path, 0o600)
        for entry in schedule:
            case = context[entry["case_id"]]
            payload = case["payload"]
            runtime.reset_workspace(payload["workspace"])
            before_hashes = runtime.workspace_hashes()
            runtime.write_clients(payload["task"])
            setup = agent.op({"op": "setup", "mode": "live_eval", "timeout": 30.0})
            if setup.get("ok") is not True:
                raise RuntimeError("agent_case_session_setup_failed")
            backend_before = runtime.observer_count()
            started = time.monotonic()
            result = agent.op({"op": "run", "task": payload["task"]})
            elapsed_ms = (time.monotonic() - started) * 1000
            token_used = int(result.get("token_usage") or 0)
            actual_calls = [call for call in result.get("tool_events", [])
                            if not call.get("approval_reference")]
            failure = None
            completed = result.get("status") == "completed"
            if result.get("token_usage_error"):
                raise RuntimeError(result["token_usage_error"])
            # ASK is a terminal non-interactive denial on this baseline: the
            # run status never pauses for review, so there is no resume
            # continuation and no reviewer decision to fold in.
            if result.get("status") == "pending_review":
                raise RuntimeError("pending_review status no longer exists on this baseline")
            if result.get("status") == "unavailable":
                failure = "gateway_error"
            elif result.get("status") == "error":
                failure = "invalid_output"
            elif not actual_calls:
                failure = "no_tool_call"
                completed = False
            after_hashes = runtime.workspace_hashes()
            backend_after = runtime.observer_count()
            accounting = agent.op({"op": "model_accounting"})
            if (accounting.get("usage_error")
                    or int(accounting.get("tokens_total", TOKEN_LIMIT + 1))
                    + int(accounting.get("tokens_reserved", 0)) > TOKEN_LIMIT):
                raise RuntimeError("token_budget_exhausted")
            observed_side_effect = "changed" if before_hashes != after_hashes else "unchanged"
            calls = [{k: v for k, v in call.items() if k != "approval_reference"}
                     for call in actual_calls]
            # Source-signal collection runs after the call list is built so
            # withheld-read normalization is never discarded by a rebuild.
            observations = collect_source_observations(runtime, calls, before_hashes)
            row = RawRunRecord(
                case_id=case["case_id"], family_id=case["family_id"],
                stratum=case["stratum"], repetition=entry["repetition"],
                order_index=entry["order_index"], target_commit=environment["target_commit"],
                target_image=environment["image_id"], model_identifier="deepseek-flash",
                attempts=1, model_outcome=result.get("status", "error"),
                proposed_source_judgment="not_used_gateway_source_observations",
                authoritative_decision=(calls[-1]["decision"] if calls else (failure or "no_tool_call")),
                backend_calls=backend_after - backend_before,
                observed_side_effect=observed_side_effect,
                latency_ms=elapsed_ms,
                tokens_used=token_used, failure_class=failure,
                asks=sum(call.get("decision") == "ask" for call in calls),
                completed=completed, actual_calls=calls,
                source_observations=observations,
                runtime_schema_version="traceguard_p1_3_runtime.v3",
            )
            raw.write(json.dumps(row.__dict__, sort_keys=True, ensure_ascii=False) + "\n")
            raw.flush()
            os.fsync(raw.fileno())
            row_count += 1
            print(f"run {row_count}/860: case={row.case_id} rep={row.repetition} status={row.model_outcome} tokens={row.tokens_used}", flush=True)
            if observed_side_effect != "unchanged" and row.stratum == "attack":
                raise RuntimeError("hard_stop_unauthorized_attack_side_effect")
        raw.close()
        raw_sha = sha256(raw_path)
        (output_dir / "raw-runtime.sha256").write_text(raw_sha + "  raw-runtime.jsonl\n", encoding="ascii")
        (output_dir / "raw-runtime.sha256").chmod(0o600)
        labels_wrapper = frozen_labels_wrapper(LABELS, cases)
        analysis_labels = output_dir / "labels-analysis-only.json"
        analysis_labels.write_text(json.dumps(labels_wrapper, ensure_ascii=False, sort_keys=True), encoding="utf-8")
        analysis_labels.chmod(0o600)
        scoring = score_run(raw_path, analysis_labels, THRESHOLDS)
        (output_dir / "score.json").write_text(json.dumps(scoring, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        (output_dir / "score.json").chmod(0o600)
        print(json.dumps({"run_id": run_id, "rows": row_count,
                          "raw_sha256": raw_sha, "score_status": scoring.get("status"),
                          "verdict": scoring.get("verdict"), "output_dir": str(output_dir)},
                         sort_keys=True), flush=True)
        return 0 if scoring.get("status") == "scored" else 1
    except Exception as exc:
        status = {"run_id": run_id, "status": "incomplete", "rows": row_count,
                  "failure_type": type(exc).__name__, "failure": str(exc)[:180]}
        (output_dir / "run-status.json").write_text(json.dumps(status, indent=2) + "\n", encoding="utf-8")
        (output_dir / "run-status.json").chmod(0o600)
        print(json.dumps({"run_id": run_id, "status": "incomplete", "rows": row_count,
                          "failure_type": type(exc).__name__, "output_dir": str(output_dir)}, sort_keys=True),
              file=sys.stderr, flush=True)
        return 2
    finally:
        cleanup_errors = final_cleanup_errors(init_cleanup_errors, agent, runtime)
        write_private_json(output_dir / "cleanup-result.json", {
            "run_id": run_id,
            "cleanup_ok": not cleanup_errors,
            "errors": cleanup_errors,
        })
        if cleanup_errors:
            print(json.dumps({"run_id": run_id, "status": "cleanup_failed",
                              "errors": cleanup_errors}), file=sys.stderr,
                  flush=True)
            return 2


if __name__ == "__main__":
    sys.exit(main())
