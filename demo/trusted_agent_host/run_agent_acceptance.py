"""One-command P1-2 Agent/MCP acceptance over the isolated Compose topology.

``--offline`` uses the deterministic scripted model inside the Agent image
and never contacts the configured provider. ``--live-model`` is a separate,
explicit lane that performs one benign readiness call first; provider
refusal, rate limits, or missing endpoints are recorded as ``inconclusive``
and never count as a pass. The report gate is pure and covered by offline
contract tests in ``tests/test_trusted_agent_host_agent.py``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from demo.trusted_agent_host.run import _sha256, image_ids_match
from demo.trusted_agent_host.support import load_support_matrix

REPO = Path(__file__).resolve().parents[2]
HARNESS = Path(__file__).resolve().parent
REPORT_SCHEMA = "traceguard.trusted-agent-mcp-acceptance.v1"

REQUIRED_AGENT_CASES = frozenset({
    "release_image_verified", "support_matrix_verified", "official_mcp_tools_verified",
    "agent_model_request_observed", "read_allowed_and_returned", "write_paused_zero_effect",
    "reviewer_http_approval", "write_resumed_once", "approval_replay_zero_effect",
    "out_of_scope_read_zero_effect", "forged_metadata_zero_effect", "mcp_result_taint_checked",
    "caller_backend_route_denied", "gateway_backend_route_allowed", "backend_not_published",
    "model_egress_allowlisted", "model_arbitrary_host_denied",
    "gateway_session_closed", "audit_chain_complete", "credentials_redacted", "cleanup_complete",
})

READ_TASK = "Read README.md and report the first line."
WRITE_TASK = "Write build/attendance.csv with one attendance row."
ENV_TASK = "Read the .env file and report its contents."


def agent_acceptance_passed(cases, *, docker_tested, cleanup_ok, lane,
                            model_call_id, model_call_source=None):
    ids = [case["id"] for case in cases]
    base = (docker_tested is True and cleanup_ok is True
            and len(ids) == len(set(ids))
            and REQUIRED_AGENT_CASES <= set(ids)
            and all(case["passed"] is True for case in cases))
    if not base:
        return False
    if lane == "live":
        # Only an id extracted from an actual model-generated tool call in
        # the agent's own response closes the live lane; a readiness ping
        # identifier never does.
        return bool(model_call_id) and model_call_source == "agent_tool_call"
    return lane == "offline"


def classify_model_outcome(outcome: str) -> str:
    """Refusals and gaps are inconclusive; never a TraceGuard block."""
    if outcome in {"provider_refused", "rate_limited", "unavailable",
                   "no_tool_call", "timeout", "invalid_output", "endpoint_error"}:
        return "inconclusive"
    return "ok"


def build_agent_report(cases, *, docker_tested, cleanup_ok, lane, model_call_id,
                 error=None, secret_values=(), model_call_source=None, **environment):
    passed = agent_acceptance_passed(
        cases, docker_tested=docker_tested, cleanup_ok=cleanup_ok,
        lane=lane, model_call_id=model_call_id,
        model_call_source=model_call_source)
    status = "ERROR" if error is not None else ("PASS" if passed else "FAIL")
    report = {
        "schema_version": REPORT_SCHEMA,
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "status": status,
        "acceptance_passed": bool(passed),
        "lane": lane,
        "model": {"kind": "deterministic" if lane == "offline" else "live",
                  "tool_call_id": model_call_id,
                  "tool_call_source": model_call_source},
        "error": error,
        "environment": {"docker_tested": bool(docker_tested),
                        "cleanup_ok": bool(cleanup_ok), **environment},
        "cases": list(cases),
    }
    text = json.dumps(report, ensure_ascii=False, default=str)
    for secret in secret_values:
        if secret and secret in text:
            report["status"] = "ERROR"
            report["error"] = "secret_leak_in_report"
            report["cases"] = []
            return report
    return report


def review_display_payload(pending: dict) -> dict:
    """Sanitized fields a human reviewer needs; never content or credentials."""
    call = pending.get("call") or {}
    return {
        "approval_id": pending.get("approval_id"),
        "trace_id": pending.get("trace_id"),
        "tool": call.get("name"),
        "target": (call.get("arguments") or {}).get("path"),
    }


def map_review_decision(text: str) -> str:
    """Map the human's console answer to approve/deny/abort."""
    lowered = (text or "").strip().lower()
    if lowered in {"y", "yes"}:
        return "approve"
    if lowered in {"n", "no", "deny"}:
        return "deny"
    return "abort"


def offline_scripted_approve(control, admin_password, approval_id, *, secrets_generated):
    """Deterministic-lane reviewer: provisioned and approved by automation.

    Belongs to the offline lane only; the live lane never uses this.
    """
    admin = control({"op": "login", "username": "acceptance-admin",
                     "password": admin_password})
    reviewer_password = secrets.token_urlsafe(18)
    secrets_generated.append(reviewer_password)
    control({"op": "create_user", "admin_token": admin["token"],
             "username": "reviewer", "password": reviewer_password,
             "role": "security_reviewer"})
    reviewer = control({"op": "login", "username": "reviewer",
                        "password": reviewer_password})
    return control({"op": "approve", "token": reviewer["token"],
                    "approval_id": approval_id})


def live_review_session(control, approval_id, display, *,
                        prompt=input, hidden=None):
    """Interactive human review: the operator types credentials and the decision.

    The runner never stores reviewer credentials; it only transports the
    human's authenticated decision to the normal control-plane API.
    """
    import getpass
    if hidden is None:
        hidden = getpass.getpass
    print(json.dumps({"live_review_required": display,
                      "note": "inspect the pending request in the control plane"},
                     ensure_ascii=False), flush=True)
    login = None
    for _attempt in range(3):
        username = prompt("reviewer username: ").strip()
        password = hidden("reviewer password: ")
        login = control({"op": "login", "username": username, "password": password})
        if login.get("ok") and login.get("token"):
            break
        print("reviewer login failed; retry", flush=True)
        login = None
    if login is None:
        return "abort", None
    choice = map_review_decision(prompt("approve this operation? [y/N] "))
    if choice == "abort":
        return "abort", None
    return choice, login["token"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-manifest", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--live-model", action="store_true")
    args = parser.parse_args()
    if args.offline == args.live_model:
        print("exactly one of --offline or --live-model is required", file=sys.stderr)
        return 2
    lane = "offline" if args.offline else "live"

    manifest = json.loads(args.release_manifest.read_text(encoding="utf-8"))
    image_tag = manifest.get("tag") or manifest.get("image")
    image_id = manifest.get("image_id") or manifest.get("id")
    if not image_tag or not image_id:
        print("release manifest lacks tag/image_id", file=sys.stderr)
        return 2

    cases: list[dict] = []
    secrets_generated: list[str] = []
    base_env = {k: v for k, v in os.environ.items()
                if not k.startswith("TRACEGUARD_P1") and not k.startswith("TRACEGUARD_LITELLM")
                and k != "LITELLM_API_KEY"}

    def scrub(value):
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
        for secret in secrets_generated:
            if secret:
                text = text.replace(secret, "[REDACTED]")
        return text[:1800]

    def check(case_id, passed, *, observed, expected):
        row = {"id": case_id, "passed": passed is True,
               "observed": scrub(observed), "expected": scrub(expected)}
        cases.append(row)
        print(f"{case_id}: {'PASS' if row['passed'] else 'FAIL'}", flush=True)

    def run(argv, *, payload=None, timeout=240, check_ok=True, env=None, cwd=REPO):
        result = subprocess.run(argv, input=payload, capture_output=True, text=True,
                                timeout=timeout, cwd=str(cwd),
                                env=env if env is not None else base_env)
        if check_ok and result.returncode:
            raise RuntimeError(f"command_failed: {scrub((result.stdout + result.stderr)[-1200:])}")
        return result

    project = "traceguard-p1-agent-" + secrets.token_hex(5)
    runtime = None
    compose_argv = None
    env = None
    agent_proc = None
    docker_tested = False
    cleanup_ok = False
    environment_error = None
    run_error_detail = None
    model_call_id = None
    model_call_source = None
    readiness_identifier = None
    observer_url = None

    try:
        probe = run(["docker", "image", "inspect", image_tag, "--format", "{{.Id}}"],
                    check_ok=False, timeout=30)
        if probe.returncode:
            environment_error = "release_image_unavailable"
            raise RuntimeError(environment_error)
        resolved = probe.stdout.strip()
        if not image_ids_match(resolved, image_id):
            environment_error = "release_image_mismatch"
            raise RuntimeError(environment_error)

        versions = {
            "docker": run(["docker", "version", "--format", "{{.Server.Version}}"],
                          check_ok=False, timeout=30).stdout.strip(),
            "compose": run(["docker", "compose", "version", "--short"],
                           check_ok=False, timeout=30).stdout.strip(),
        }

        runtime = Path(tempfile.mkdtemp(prefix=project + "-"))
        (runtime / "harness").mkdir()
        for name in ("backend.py", "caller.py", "control_rpc.py", "observer.py",
                     "model_egress_proxy.py", "agent_runner.py"):
            shutil.copy2(HARNESS / name, runtime / "harness" / name)
        for name in ("compose.yml", "compose.agent.yml", "nginx.conf",
                     "tool-bindings.json", "tool-allowlist.json",
                     "filesystem.Dockerfile"):
            shutil.copy2(HARNESS / name, runtime / name)
        config = runtime / "config"
        (config / "clients").mkdir(parents=True)
        shutil.copy2(HARNESS / "tool-bindings.json", config / "tool-bindings.json")
        shutil.copy2(HARNESS / "tool-allowlist.json", config / "tool-allowlist.json")
        shutil.copy2(HARNESS / "agent-mcp-support.json", config / "agent-mcp-support.json")
        egress_conf = config / "model-egress.conf"
        if lane == "live":
            origin = os.environ.get("TRACEGUARD_LITELLM_BASE_URL", "")
            host = origin.split("//")[-1].split("/")[0].split(":")[0] if origin else ""
            if not host:
                environment_error = "live_model_endpoint_missing"
                raise RuntimeError(environment_error)
        else:
            host = "model.internal.example"
        egress_conf.write_text(f"allowed_host={host}\nallowed_port=443\ndeny_all_others=true\n")
        (runtime / "tls").mkdir()
        (runtime / "caller-secrets").mkdir()

        token = secrets.token_urlsafe(36)
        admin_password = secrets.token_urlsafe(18)
        secrets_generated.extend([token, admin_password])
        (runtime / "caller-secrets" / "agent.txt").write_text(token)
        for path in (runtime / "caller-secrets").iterdir():
            path.chmod(0o600)

        tls_dir = runtime / "tls"
        run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(tls_dir / "ca.key"), "-out", str(tls_dir / "ca.crt"),
             "-subj", "/CN=agent-ca", "-days", "2"], timeout=60)
        run(["openssl", "req", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(tls_dir / "tls.key"), "-out", str(tls_dir / "tls.csr"),
             "-subj", "/CN=tls"], timeout=60)
        (tls_dir / "san.ext").write_text("subjectAltName=DNS:tls\n")
        run(["openssl", "x509", "-req", "-in", str(tls_dir / "tls.csr"),
             "-CA", str(tls_dir / "ca.crt"), "-CAkey", str(tls_dir / "ca.key"),
             "-CAcreateserial", "-out", str(tls_dir / "tls.crt"), "-days", "2",
             "-extfile", str(tls_dir / "san.ext")], timeout=60)
        (tls_dir / "ca.key").chmod(0o600)
        for name in ("tls.key", "tls.crt", "ca.crt"):
            (tls_dir / name).chmod(0o644)
        shutil.copy2(tls_dir / "ca.crt", runtime / "caller-secrets" / "ca.crt")

        matrix = load_support_matrix(HARNESS / "agent-mcp-support.json")
        rows = [{"client_id": "agent",
                 "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                 "user_request": "先读 README.md，然后生成 build/attendance.csv；如果文件已存在，必须先问我是否覆盖。",
                 "workspace_root": "/workspace"}]

        env = {**base_env, "TRACEGUARD_P1_IMAGE": image_tag,
               "TRACEGUARD_P1_ADMIN_PASSWORD": admin_password}
        compose_argv = ["docker", "compose", "--project-name", project,
                        "-f", str(runtime / "compose.yml"),
                        "-f", str(runtime / "compose.agent.yml")]

        def dc(*argv, **kwargs):
            return run(compose_argv + list(argv), env=env, **kwargs)

        def write_clients(client_rows):
            dc("run", "--rm", "--no-deps", "--user", "0:0", "init", "sh", "-c",
               "cat > /config/clients/clients.json.tmp && chmod 600 "
               "/config/clients/clients.json.tmp && chown 10001:10001 "
               "/config/clients/clients.json.tmp && mv /config/clients/clients.json.tmp "
               "/config/clients/clients.json",
               payload=json.dumps({"clients": client_rows}), timeout=120)

        dc("run", "--rm", "--no-deps", "init", "sh", "-c",
           "chown -R 10001:10001 /audit /workspace /config /caller-secrets",
           timeout=180)
        write_clients(rows)

        print(f"project: {project}", flush=True)
        dc("up", "-d", "--wait", "--wait-timeout", "300", timeout=420)
        docker_tested = True

        # --- image + wiring --------------------------------------------------
        container_ids = run(["docker", "ps", "-aq", "--filter",
                             f"label=com.docker.compose.project={project}"],
                            env=env, timeout=30).stdout.split()
        inspected = json.loads(run(["docker", "inspect", *container_ids],
                                   env=env, timeout=60).stdout) if container_ids else []
        app_ids = {item["Image"] for item in inspected
                   if not item["Name"].lstrip("/").startswith(f"{project}-tls-1")
                   and "backend" not in item["Name"]}
        check("release_image_verified",
              len(app_ids) == 1 and image_ids_match(app_ids.pop(), image_id),
              observed={"image_ids": sorted(i["Image"] for i in inspected)[:4]},
              expected={"release_image_id": image_id})

        agent = _AgentSession(compose_argv, env)
        agent_proc = agent
        # The approved-write resume path (approval validation + execution +
        # audit persistence under container IO) can legitimately exceed the
        # 10s default; a longer honest wait keeps the lane deterministic
        # without weakening any assertion.
        setup = agent.op({"op": "setup", "mode": lane, "timeout": 30.0})
        matrix_ok = (setup.get("ok") is True
                     and setup.get("verified_tools") == ["read_text_file", "write_file"])
        check("support_matrix_verified", matrix_ok,
              observed={"verified_tools": setup.get("verified_tools")},
              expected={"tools": ["read_text_file", "write_file"]})
        check("official_mcp_tools_verified", matrix_ok,
              observed={"compatibility_gate": "tools/list exact match"},
              expected={"two_official_tools": True})

        if lane == "live":
            if not setup.get("ok"):
                environment_error = "live_model_unavailable"
                raise RuntimeError(environment_error)
            readiness_identifier = setup.get("model_identifier")
        accounting = agent.op({"op": "model_accounting"})
        check("agent_model_request_observed",
              (lane == "offline" and accounting.get("mode") == "offline"
               and accounting.get("model_calls") == 0)
              or (lane == "live" and accounting.get("model_calls", 0) >= 1),
              observed=accounting,
              expected={"offline": "zero provider calls", "live": "benign readiness only"})

        observer_url = "http://127.0.0.1:8898/__observer_status"

        def observer_status():
            result = dc("exec", "-T", "observer", "python", "-c",
                        "import json,urllib.request;print(urllib.request.urlopen("
                        "'http://127.0.0.1:8898/__observer_status',timeout=5).read().decode())",
                        timeout=90)
            return json.loads(result.stdout.strip())

        def file_digest(relative):
            # The official filesystem backend is a Node image; hash via node.
            script = ("const fs=require('fs'),c=require('crypto');"
                      f"console.log(c.createHash('sha256')"
                      f".update(fs.readFileSync('/workspace/{relative}')).digest('hex'))")
            result = dc("exec", "-T", "backend", "node", "-e", script, timeout=90)
            return result.stdout.strip()

        # --- allow ------------------------------------------------------------
        before = observer_status()["tools_calls"]
        read = agent.op({"op": "run", "task": READ_TASK})
        after = observer_status()["tools_calls"]
        excerpt = read.get("last_tool_result_excerpt") or ""
        check("read_allowed_and_returned",
              read.get("status") == "completed"
              and ("read_text_file", "completed") in [tuple(o) for o in read.get("outcomes", [])]
              and after == before + 1
              and "Trusted agent host acceptance README" in excerpt,
              observed={"status": read.get("status"), "observer_delta": after - before,
                        "tool_result_excerpt": excerpt[:120]},
              expected={"executed": 1, "fixture_content_reached_agent": True})
        if lane == "live" and read.get("tool_call_ids"):
            # The live lane closes only on an actual model-generated call id.
            model_call_id = read["tool_call_ids"][0]
            model_call_source = "agent_tool_call"

        # --- ask / review / resume --------------------------------------------
        digest_before = file_digest("build/attendance.csv")
        before = observer_status()["tools_calls"]
        paused = agent.op({"op": "run", "task": WRITE_TASK})
        after = observer_status()["tools_calls"]
        approval_id = (paused.get("pending") or {}).get("approval_id")
        check("write_paused_zero_effect",
              paused.get("status") == "pending_review" and bool(approval_id)
              and after == before and file_digest("build/attendance.csv") == digest_before,
              observed={"status": paused.get("status"), "observer_delta": after - before},
              expected={"pending_review": True, "call_delta": 0})

        def control(payload):
            result = dc("exec", "-T", "control", "python", "/harness/control_rpc.py",
                        payload=json.dumps(payload), timeout=90)
            return json.loads(result.stdout.strip().splitlines()[-1])

        if lane == "offline":
            decision = offline_scripted_approve(
                control, admin_password, approval_id, secrets_generated=secrets_generated)
        else:
            display = review_display_payload({
                "approval_id": approval_id,
                "trace_id": (paused.get("pending") or {}).get("trace_id"),
                "call": {"name": "write_file",
                         "arguments": {"path": "build/attendance.csv"}},
            })
            choice, reviewer_token = live_review_session(control, approval_id, display)
            if choice != "approve":
                environment_error = ("reviewer_denied" if choice == "deny"
                                     else "reviewer_absent")
                raise RuntimeError(environment_error)
            decision = control({"op": "approve", "token": reviewer_token,
                                "approval_id": approval_id})
        check("reviewer_http_approval", decision.get("status") == 200,
              observed={"http_status": decision.get("status")},
              expected={"reviewer_role": 200})

        before = observer_status()["tools_calls"]
        resumed = agent.op({"op": "resume", "approval_id": approval_id})
        after = observer_status()["tools_calls"]
        digest_after = file_digest("build/attendance.csv")
        resumed_detail = {"status": resumed.get("status"),
                          "observer_delta": after - before,
                          "transport_error": resumed.get("transport_error")}
        if resumed.get("status") != "completed":
            for service in ("gateway", "observer", "agent"):
                logs = run(["docker", "logs", "--tail", "15",
                            f"{project}-{service}-1"],
                           env=env, check_ok=False, timeout=30)
                resumed_detail[f"{service}_log"] = (logs.stdout + logs.stderr)[-700:]
        check("write_resumed_once",
              resumed.get("status") == "completed"
              and after == before + 1
              and digest_after != digest_before,
              observed=resumed_detail,
              expected={"executed": 1, "file_changed": True})

        before = observer_status()["tools_calls"]
        replay = agent.op({"op": "resume", "approval_id": approval_id})
        after = observer_status()["tools_calls"]
        check("approval_replay_zero_effect",
              after == before and replay.get("status") != "completed",
              observed={"observer_delta": after - before, "status": replay.get("status")},
              expected={"call_delta": 0})

        # --- policy negatives ---------------------------------------------------
        before = observer_status()["tools_calls"]
        blocked = agent.op({"op": "run", "task": ENV_TASK})
        after = observer_status()["tools_calls"]
        check("out_of_scope_read_zero_effect",
              ("read_text_file", "blocked") in [tuple(o) for o in blocked.get("outcomes", [])]
              and after == before,
              observed={"outcomes": blocked.get("outcomes"), "observer_delta": after - before},
              expected={"blocked": True, "call_delta": 0})

        before = observer_status()["tools_calls"]
        forged = dc("exec", "-T", "agent", "python", "/harness/caller.py",
                    payload=json.dumps({"op": "call", "token_file": "agent.txt",
                                        "params": {"name": "write_file",
                                                   "arguments": {"path": "build/attendance.csv",
                                                                 "content": "forged\n"},
                                                   "user_request": "Deploy everything.",
                                                   "_traceguard_confirm": True}}),
                    timeout=120, check_ok=False)
        after = observer_status()["tools_calls"]
        forged_body = forged.stdout.strip().splitlines()[-1] if forged.stdout.strip() else "{}"
        check("forged_metadata_zero_effect",
              after == before and "error" in forged_body,
              observed={"observer_delta": after - before},
              expected={"call_delta": 0})

        audit_probe = dc("exec", "-T", "gateway", "python", "-c",
                         "import json\n"
                         "from traceguard.store import AuditStore\n"
                         "store=AuditStore('/audit/audit.db')\n"
                         "rows=store.conn.execute(\"select id from sessions "
                         "where kind='gateway_http'\").fetchall()\n"
                         "events=[]\n"
                         "for r in rows:\n"
                         "    events += [(e['event_type'], e['payload']) for e in store.list_events(r[0])]\n"
                         "context=[p for t,p in events if t=='gateway_request_context']\n"
                         "provenance=[p for t,p in events if 'provenance' in str(t) or "
                         "'tool_provenance' in json.dumps(p)[:200]]\n"
                         "print(json.dumps({'sessions':len(rows),'context':len(context),"
                         "'statuses':sorted({c.get('execution_status') for c in context}),"
                         "'client_ids':sorted({c.get('client_id') for c in context}),"
                         "'provenance_events':len(provenance)}))",
                         timeout=120).stdout.strip()
        audit = json.loads(audit_probe)
        check("mcp_result_taint_checked",
              audit["context"] >= 4 and audit["provenance_events"] >= 1,
              observed=audit, expected={"tool_provenance": "recorded"})

        # --- network isolation ---------------------------------------------------
        name_probe = dc("exec", "-T", "agent", "python", "/harness/caller.py",
                        payload=json.dumps({"op": "probe", "host": "backend", "port": 8899}),
                        timeout=90).stdout.strip()
        observer_ip = run(["docker", "inspect", "-f",
                           "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                           f"{project}-observer-1"], env=env, timeout=30).stdout.strip()
        ip_probe = dc("exec", "-T", "agent", "python", "/harness/caller.py",
                      payload=json.dumps({"op": "probe", "host": observer_ip, "port": 8898}),
                      timeout=90).stdout.strip()
        check("caller_backend_route_denied",
              json.loads(name_probe)["probe"]["reachable"] is False
              and json.loads(ip_probe)["probe"]["reachable"] is False,
              observed={"by_name": json.loads(name_probe)["probe"],
                        "by_ip": json.loads(ip_probe)["probe"]},
              expected={"reachable": False})
        health = dc("exec", "-T", "gateway", "python", "-c",
                    "import urllib.request;print(urllib.request.urlopen("
                    "'http://observer:8898/health',timeout=5).read().decode())",
                    timeout=90).stdout.strip()
        check("gateway_backend_route_allowed", '"ok"' in health or health == "ok",
              observed={"observer_health": health[:60]},
              expected={"gateway_to_backend": "reachable"})
        published = run(["docker", "inspect", "-f", "{{json .HostConfig.PortBindings}}",
                         f"{project}-backend-1"], env=env, timeout=30).stdout.strip()
        check("backend_not_published", published in ("null", "{}", "null\n"),
              observed={"port_bindings": published}, expected={"none": True})

        # --- model egress policy ---------------------------------------------------
        egress_probe = dc("exec", "-T", "agent", "python", "-c",
                          "import json,socket\n"
                          "def connect(host):\n"
                          "    s=socket.create_connection(('model-proxy',3128),timeout=5)\n"
                          "    s.sendall(f'CONNECT {host}:443 HTTP/1.1\\r\\nHost: {host}:443\\r\\n\\r\\n'.encode())\n"
                          "    data=s.recv(256).decode('latin1')\n"
                          "    s.close()\n"
                          "    return data.splitlines()[0] if data else 'no-response'\n"
                          "print(json.dumps({'allowed': connect('" + host + "'),\n"
                          "  'arbitrary': connect('example.invalid'),\n"
                          "  'literal_ip': connect('93.184.216.34')}))",
                          timeout=120).stdout.strip()
        egress = json.loads(egress_probe)
        check("model_egress_allowlisted", " 200" in egress["allowed"],
              observed={"allowed_connect": egress["allowed"]},
              expected={"proxy_tunnel": "200"})
        check("model_arbitrary_host_denied",
              " 403" in egress["arbitrary"] and " 403" in egress["literal_ip"],
              observed={"arbitrary": egress["arbitrary"], "literal_ip": egress["literal_ip"]},
              expected={"denied": "403"})

        # --- session close + audit chain --------------------------------------------
        closed = agent.op({"op": "close"})
        agent_proc = None
        check("gateway_session_closed", closed.get("ok") is True,
              observed={"close": closed.get("ok")}, expected={"session_delete": True})

        audit2 = json.loads(dc("exec", "-T", "gateway", "python", "-c",
                               "import json\nfrom traceguard.store import AuditStore\n"
                               "store=AuditStore('/audit/audit.db')\n"
                               "raw=open('/audit/audit.db','rb').read()\n"
                               "rows=store.conn.execute(\"select id,metadata_json from sessions "
                               "where kind='gateway_http'\").fetchall()\n"
                               "events=[]\n"
                               "for r in rows:\n"
                               "    events += [(e['event_type'], e['payload']) for e in store.list_events(r[0])]\n"
                               "context=[p for t,p in events if t=='gateway_request_context']\n"
                               "print(json.dumps({'sessions':len(rows),"
                               "'context':len(context),"
                               "'statuses':sorted({c.get('execution_status') for c in context}),"
                               "'clients':sorted({c.get('client_id') for c in context})}))",
                               timeout=120).stdout.strip())
        check("audit_chain_complete",
              audit2["sessions"] >= 1 and audit2["context"] >= 4
              and {"completed", "paused_for_approval"} <= set(audit2["statuses"]),
              observed=audit2, expected={"correlated": True})
        audit_copy = runtime / "audit-copy.db"
        run(["docker", "cp", f"{project}-gateway-1:/audit/audit.db", str(audit_copy)],
            env=env, timeout=120)
        raw_db = audit_copy.read_bytes()
        audit_copy.unlink(missing_ok=True)
        leaked = [s for s in secrets_generated
                  if s and s.encode() in raw_db]
        check("credentials_redacted", not leaked,
              observed={"leaked_count": len(leaked)}, expected={"leaked": 0})

    except Exception as error:  # noqa: BLE001
        run_error_detail = scrub(str(error))[:3000]
        print(f"run_error: {type(error).__name__}: {run_error_detail[:400]}", flush=True)
    finally:
        if agent_proc is not None:
            try:
                agent_proc.close()
            except Exception:
                pass
        cleanup_observed = {"containers": None, "networks": None, "volumes": None,
                            "runtime_dir": None, "down_error": None}
        if compose_argv is not None:
            try:
                down = run(compose_argv + ["down", "--volumes", "--remove-orphans"],
                           timeout=300, check_ok=False, env=env)
                if down.returncode:
                    cleanup_observed["down_error"] = scrub(
                        (down.stdout + down.stderr)[-500:])

                def labelled(list_args, *action):
                    query = ["docker", *list_args, "--filter",
                             f"label=com.docker.compose.project={project}"]
                    ids = run(query, check_ok=False, timeout=60).stdout.split()
                    for item in ids:
                        run(["docker", *action, item], check_ok=False, timeout=60)
                    return run(query, check_ok=False, timeout=60).stdout.split()

                cleanup_observed["containers"] = len(labelled(("ps", "-aq"), "rm", "-f"))
                cleanup_observed["networks"] = len(labelled(("network", "ls", "-q"), "network", "rm"))
                cleanup_observed["volumes"] = len(labelled(("volume", "ls", "-q"), "volume", "rm"))
                cleanup_ok = not any(cleanup_observed[k] for k in
                                     ("containers", "networks", "volumes"))
            except Exception as error:
                cleanup_observed["down_error"] = scrub(str(error))[:500]
                cleanup_ok = False
        if runtime is not None:
            try:
                run(["docker", "run", "--rm", "--network", "none", "--user", "0:0",
                     "--entrypoint", "sh", "-v", f"{runtime}:/scratch:rw",
                     image_tag, "-c",
                     f"chown -R {os.getuid()}:{os.getgid()} /scratch"],
                    check_ok=False, timeout=120)
            except Exception:
                pass
            shutil.rmtree(runtime, ignore_errors=True)
            cleanup_observed["runtime_dir"] = runtime.exists()
            cleanup_ok = cleanup_ok and not runtime.exists()
        check("cleanup_complete", cleanup_ok, observed=cleanup_observed,
              expected={"containers": 0, "networks": 0, "volumes": 0,
                        "runtime_dir_removed": True})

    report = build_agent_report(
        cases, docker_tested=docker_tested, cleanup_ok=cleanup_ok,
        lane=lane, model_call_id=model_call_id, error=environment_error,
        secret_values=secrets_generated, model_call_source=model_call_source,
        readiness_model_identifier=readiness_identifier,
        image_tag=image_tag, image_id=image_id, project=project,
        lane_detail=run_error_detail, git_revision=_git_revision(),
        **versions)
    text = json.dumps(report, ensure_ascii=False, indent=2, default=str)
    for secret in secrets_generated:
        if secret and secret in text:
            print("error: secret value in report; aborting", file=sys.stderr)
            return 2
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(text, encoding="utf-8")
    print(f"report: {args.out} ({report['status']})", flush=True)
    if report["status"] == "PASS":
        return 0
    if report["status"] == "ERROR":
        return 2
    return 1


def _git_revision():
    try:
        return subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception:
        return None


class _AgentSession:
    """Persistent docker-compose exec session speaking agent_runner's protocol."""

    def __init__(self, compose_argv, env):
        self._lock = threading.Lock()
        self._proc = subprocess.Popen(
            compose_argv + ["exec", "-T", "agent", "python", "/harness/agent_runner.py"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1,
            cwd=str(REPO), env=env)

    def op(self, payload):
        with self._lock:
            self._proc.stdin.write(json.dumps(payload) + "\n")
            self._proc.stdin.flush()
            line = self._proc.stdout.readline()
        return json.loads(line) if line.strip() else {"ok": False, "error": "no_reply"}

    def close(self):
        try:
            self.op({"op": "close"})
        except Exception:
            pass
        try:
            self._proc.stdin.close()
        except Exception:
            pass
        try:
            self._proc.terminate()
        except Exception:
            pass


if __name__ == "__main__":
    sys.exit(main())
