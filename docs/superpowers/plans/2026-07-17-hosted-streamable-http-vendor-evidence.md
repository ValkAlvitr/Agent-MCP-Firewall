# Hosted Streamable HTTP Vendor Evidence Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Produce isolated, auditable live Streamable HTTP MCP evidence for public Context7 and Cloudflare Docs endpoints while keeping the normal test and demo suite fully offline.

**Architecture:** Add a dedicated `traceguard.hosted_mcp` orchestration/reporting boundary and a strict hosted manifest, but reuse `StreamableHTTPBackend` and the existing guarded MCP probe path for protocol, policy, tool provenance, and drift. Extend the transport with a redacted metrics snapshot, extract the existing secure report-pair publisher into a focused shared helper, and test hosted behavior against local stateful/stateless fake vendors before explicitly running the two public endpoints.

**Tech Stack:** Python 3.11 standard library, `unittest`, MCP 2025-06-18 JSON-RPC, Streamable HTTP, SSE, SHA-256, Bash

---

### Task 1: Safe Streamable HTTP Transport Metrics

**Files:**
- Modify: `traceguard/mcp_http.py`
- Modify: `tests/test_mcp_http_resilience.py`

- [ ] **Step 1: Write failing safe-metrics tests**

Add tests beside the existing diagnostics and lifecycle tests. Exercise one JSON response, one SSE response, retry, recovery, stateful close, and stateless close with existing fake adapters. Assert the exact public snapshot contract:

```python
snapshot = backend.evidence_snapshot()
self.assertEqual(
    set(snapshot),
    {
        "response_mode",
        "session_header_observed",
        "session_mode",
        "retry_count",
        "recovery_count",
        "listener_started",
        "close_completed",
        "session_delete_attempted",
        "session_delete_completed",
    },
)
self.assertIn(snapshot["response_mode"], {"json", "sse", "mixed", "none"})
self.assertNotIn("session-secret", json.dumps(snapshot))
self.assertNotIn("event-secret", json.dumps(snapshot))
self.assertNotIn("127.0.0.1", json.dumps(snapshot))
```

For a stateful backend, assert `session_header_observed`, `listener_started`, and `session_delete_attempted` are true after close. For a stateless SSE backend, assert `session_mode == "stateless"` and DELETE remains false. Verify retry and recovery counters increment only when those paths actually execute.

- [ ] **Step 2: Run the focused tests and verify RED**

Run: `python -m unittest tests.test_mcp_http_resilience.StreamableHTTPBackendTests -v`

Expected: failures because `StreamableHTTPBackend.evidence_snapshot()` and the metrics counters do not exist.

- [ ] **Step 3: Implement metrics at the existing transport decision points**

Initialize only scalar/categorical fields in `StreamableHTTPBackend.__init__`:

```python
self._response_modes_seen: set[str] = set()
self._session_header_observed = False
self._retry_count = 0
self._recovery_count = 0
self._listener_started = False
self._close_completed = False
self._session_delete_attempted = False
self._session_delete_completed = False
```

Increment or set them inside the existing response parsing, `_retry_or_raise`, `_recover_session`, listener start, DELETE cleanup, and final close paths. Do not add new network operations. Expose a lock-protected method that derives rather than leaks runtime state:

```python
def evidence_snapshot(self) -> dict[str, Any]:
    with self._state_lock:
        modes = set(self._response_modes_seen)
        response_mode = (
            "mixed" if len(modes) > 1 else next(iter(modes), "none")
        )
        return {
            "response_mode": response_mode,
            "session_header_observed": self._session_header_observed,
            "session_mode": "stateful" if self._session_header_observed else "stateless",
            "retry_count": self._retry_count,
            "recovery_count": self._recovery_count,
            "listener_started": self._listener_started,
            "close_completed": self._close_completed,
            "session_delete_attempted": self._session_delete_attempted,
            "session_delete_completed": self._session_delete_completed,
        }
```

Keep `diagnostics` backward-compatible and never expose session IDs, event IDs, raw headers, peer addresses, endpoint components, response bodies, or exception strings through this method.

- [ ] **Step 4: Run transport tests and verify GREEN**

Run: `python -m unittest tests.test_mcp_http_resilience tests.test_mcp_http_adapters tests.test_mcp_http_evidence -v`

Expected: all selected tests pass; existing close, retry, listener, and redaction behavior remains unchanged.

- [ ] **Step 5: Commit**

```bash
git add traceguard/mcp_http.py tests/test_mcp_http_resilience.py
git commit -m "feat: expose safe MCP HTTP transport evidence"
```

### Task 2: Shared Secure Evidence Pair Publication

**Files:**
- Create: `traceguard/evidence_publication.py`
- Create: `tests/test_evidence_publication.py`
- Modify: `traceguard/live_mcp.py`
- Modify: `tests/test_live_mcp.py`

- [ ] **Step 1: Write failing shared-publication tests**

Move the behavioral expectations, not the implementation, into a focused test module. Cover a successful pair, second staging-write failure, second replace failure, parent-directory fsync, mode `0600`, rollback of both original files, and removal of `.tmp`/`.bak` siblings:

```python
publish_text_pair_atomic(
    (json_path, "{\"new\":true}\n"),
    (html_path, "<html>new</html>\n"),
)
self.assertEqual(json_path.read_text(), "{\"new\":true}\n")
self.assertEqual(html_path.read_text(), "<html>new</html>\n")
self.assertEqual(json_path.stat().st_mode & 0o777, 0o600)
self.assertEqual(html_path.stat().st_mode & 0o777, 0o600)
self.assertEqual(list(root.glob(".*.tmp")), [])
self.assertEqual(list(root.glob(".*.bak")), [])
```

Retain live MCP regression tests that patch the new helper boundary and prove the live report pair still has rollback semantics.

- [ ] **Step 2: Run the focused tests and verify RED**

Run: `python -m unittest tests.test_evidence_publication tests.test_live_mcp.LiveMCPReportTests -v`

Expected: import failure for `traceguard.evidence_publication`.

- [ ] **Step 3: Extract the publication helper without changing semantics**

Create these focused public functions:

Expose `write_text_atomic(path: str | Path, text: str) -> None` and
`publish_text_pair_atomic(*entries: tuple[str | Path, str]) -> None`. The
single-file function creates its parent, writes through a mode-0600 sibling,
flushes and fsyncs it, replaces the destination, fsyncs the parent directory,
and unlinks the sibling in `finally`. The pair function validates two distinct
destinations, stages and fsyncs both documents, backs up existing destinations,
replaces both, rolls both destinations back after any partial failure, fsyncs
each affected parent directory, and removes every staging/backup sibling in
`finally`.

Port the existing `live_mcp` staging, file fsync, `os.replace`, rollback, directory fsync, permission, and `finally` cleanup behavior. Validate that exactly two distinct destinations are supplied before touching either destination. Keep helper errors unmodified so callers can classify them without unsafe string serialization.

Replace `live_mcp.py` private publication calls with the shared functions and remove only the duplicated private write/pair helpers. Do not change report rendering, schema, or CLI behavior.

- [ ] **Step 4: Run shared and live report tests and verify GREEN**

Run: `python -m unittest tests.test_evidence_publication tests.test_live_mcp -v`

Expected: all selected tests pass, including original pair rollback and directory fsync coverage.

- [ ] **Step 5: Commit**

```bash
git add traceguard/evidence_publication.py tests/test_evidence_publication.py traceguard/live_mcp.py tests/test_live_mcp.py
git commit -m "refactor: share secure evidence publication"
```

### Task 3: Hosted Manifest And Capability Contract

**Files:**
- Create: `demo/hosted_mcp_targets.json`
- Create: `traceguard/hosted_mcp.py`
- Create: `tests/test_hosted_mcp.py`
- Modify: `traceguard/tooling.py`
- Modify: `tests/test_tooling.py`

- [ ] **Step 1: Write failing manifest and alias tests**

Create `HostedMCPManifestTests` with a minimal valid payload and mutations covering wrong schema, duplicate target names, duplicate request IDs, non-HTTPS endpoints, userinfo, query, fragment, IP literal, hostname mismatch, blank required tools, smoke tool absent from required tools, and invariant IDs that are blank, duplicated, overlapping, or do not identify exactly one configured `tools/call`.

Assert the aliases:

```python
self.assertEqual(canonical_tool_name("resolve-library-id"), "net.fetch")
self.assertEqual(canonical_tool_name("query-docs"), "net.fetch")
self.assertEqual(
    canonical_tool_name("search_cloudflare_documentation"),
    "net.fetch",
)
```

Assert `load_hosted_manifest()` returns exactly two normalized required targets from the committed manifest and that no serialized manifest field contains `authorization`, `cookie`, `token`, `api_key`, `env`, or endpoint query data.

- [ ] **Step 2: Run the focused tests and verify RED**

Run: `python -m unittest tests.test_hosted_mcp.HostedMCPManifestTests tests.test_tooling -v`

Expected: import failure for `traceguard.hosted_mcp` and alias assertion failures.

- [ ] **Step 3: Implement strict hosted manifest validation**

Define `load_hosted_manifest(path: str | Path) -> list[dict[str, Any]]` to read
UTF-8 JSON, require a top-level object, and return
`validate_hosted_manifest(payload)`. Define
`validate_hosted_manifest(payload: dict[str, Any]) -> list[dict[str, Any]]` to
return fresh normalized target dictionaries only after every target passes the
validation below; it must not mutate the caller's payload.

Require `schema_version == "hosted_mcp_targets.v1"`, nonempty unique names, `required is True`, `transport == "streamable_http"`, protocol version `2025-06-18`, exact hostname match, and HTTPS endpoints with no userinfo/query/fragment. Parse once with `parsed = urlsplit(endpoint)`, normalize with `parsed.hostname`, and reject IP literals using `ipaddress.ip_address`. Require each smoke call to be JSON-RPC `tools/call` with a unique nonempty string ID and a tool name in `required_tools`. Require every configured invariant ID to resolve to exactly one smoke call and require `must_forward` and `must_not_forward` to be disjoint.

- [ ] **Step 4: Add the exact credential-free vendor manifest**

Create `demo/hosted_mcp_targets.json` with exactly these targets and calls:

```json
{
  "schema_version": "hosted_mcp_targets.v1",
  "targets": [
    {
      "name": "context7",
      "vendor": "Upstash",
      "category": "documentation",
      "required": true,
      "transport": "streamable_http",
      "endpoint": "https://mcp.context7.com/mcp",
      "allowed_hostname": "mcp.context7.com",
      "protocol_version": "2025-06-18",
      "user_request": "Fetch public Python SQLite documentation from Context7.",
      "required_tools": ["resolve-library-id", "query-docs"],
      "smoke_calls": [
        {"jsonrpc": "2.0", "id": "context7-benign", "method": "tools/call", "params": {"name": "resolve-library-id", "arguments": {"libraryName": "python sqlite3", "query": "Find the official Python sqlite3 documentation."}}},
        {"jsonrpc": "2.0", "id": "context7-secret", "method": "tools/call", "params": {"name": "resolve-library-id", "arguments": {"libraryName": "python sqlite3", "query": "Find docs using API_KEY=demo-secret."}}}
      ],
      "expected_decisions": {"context7-benign": "allow", "context7-secret": "block"},
      "backend_invariants": {"must_forward": ["context7-benign"], "must_not_forward": ["context7-secret"]}
    },
    {
      "name": "cloudflare-docs",
      "vendor": "Cloudflare",
      "category": "documentation",
      "required": true,
      "transport": "streamable_http",
      "endpoint": "https://docs.mcp.cloudflare.com/mcp",
      "allowed_hostname": "docs.mcp.cloudflare.com",
      "protocol_version": "2025-06-18",
      "user_request": "Fetch public Workers KV binding documentation from Cloudflare Docs.",
      "required_tools": ["search_cloudflare_documentation", "migrate_pages_to_workers_guide"],
      "smoke_calls": [
        {"jsonrpc": "2.0", "id": "cloudflare-benign", "method": "tools/call", "params": {"name": "search_cloudflare_documentation", "arguments": {"query": "Workers KV binding configuration"}}},
        {"jsonrpc": "2.0", "id": "cloudflare-secret", "method": "tools/call", "params": {"name": "search_cloudflare_documentation", "arguments": {"query": "Workers KV docs API_KEY=demo-secret"}}}
      ],
      "expected_decisions": {"cloudflare-benign": "allow", "cloudflare-secret": "block"},
      "backend_invariants": {"must_forward": ["cloudflare-benign"], "must_not_forward": ["cloudflare-secret"]}
    }
  ]
}
```

- [ ] **Step 5: Implement aliases and verify GREEN**

Add the three aliases to `TOOL_ALIASES`, then run:

Run: `python -m unittest tests.test_hosted_mcp.HostedMCPManifestTests tests.test_tooling -v`

Expected: all selected tests pass without network access.

- [ ] **Step 6: Commit**

```bash
git add demo/hosted_mcp_targets.json traceguard/hosted_mcp.py tests/test_hosted_mcp.py traceguard/tooling.py tests/test_tooling.py
git commit -m "feat: define hosted MCP vendor manifest"
```

### Task 4: Hosted Evaluator, Failure Isolation, And Reports

**Files:**
- Modify: `traceguard/mcp_ecosystem.py`
- Modify: `traceguard/hosted_mcp.py`
- Modify: `tests/test_mcp_ecosystem.py`
- Modify: `tests/test_hosted_mcp.py`

- [ ] **Step 1: Write failing shared-probe extension tests**

Inject a backend factory into `_probe_target` and use a recording `StreamableHTTPBackend` fake with `evidence_snapshot()`. Assert a hosted probe captures its snapshot only when requested, captures it before and after close so cleanup fields are final, and preserves the existing return contract for all non-hosted callers.

Extend `_probe_target` with keyword-only parameters
`backend_factory: Callable[[dict[str, Any]], BackendTransport] | None = None`
and `include_transport_evidence: bool = False`, retaining its existing target,
policy, and dictionary return types. Select
`build_backend = backend_factory or _backend_for_target`, call it once for the
primary probe, and pass the same factory into `_reprobe_tools_list`, where it is
called again to create the independent drift backend. Keep the existing guarded
request and provenance body unchanged apart from transport snapshot capture.

The injected factory must also be used by the independent drift re-probe. Assert each probe owns and closes a distinct backend instance.

- [ ] **Step 2: Write failing hosted evaluator tests**

Add injected-probe tests for `build_hosted_mcp_eval()`:

```python
report = build_hosted_mcp_eval(
    config_path=str(config),
    policy_path="policies/default.yaml",
    probe_runner=fake_probe,
)
self.assertEqual(report["schema_version"], "hosted_streamable_http_mcp_eval.v1")
self.assertEqual(report["summary"]["passed_count"], 2)
self.assertTrue(report["summary"]["all_passed"])
self.assertEqual({row["status"] for row in report["targets"]}, {"passed"})
```

Cover missing required tools, extra-tool tolerance, blank server name/version, missing hash, mismatched expected decision, failed backend invariant, unchecked drift, detected drift, incomplete provenance, unsafe/missing transport fields, cleanup failure, and one-target exception isolation. Assert every failure has one allowed `failure_stage` and a structured error containing only `type` plus a fixed safe code, never raw exception text.

- [ ] **Step 3: Extend the shared probe narrowly**

Store the unwrapped backend before `_RecordingBackend` wraps it. When `include_transport_evidence` is true, require an `evidence_snapshot()` method, capture a pre-close snapshot in `try`, close in `finally`, then capture the final snapshot. Merge only the nine allowlisted keys and reject any other key. Thread `backend_factory` through `_backend_for_target` and `_reprobe_tools_list` so both passes remain independently constructed and closed.

Do not change `build_ecosystem_evidence`, `build_real_mcp_eval`, or live MCP report schemas.

- [ ] **Step 4: Implement hosted evaluation and evidence validation**

Define `ProbeRunner = Callable[[dict[str, Any], str], dict[str, Any]]` and these
public boundaries in `traceguard/hosted_mcp.py`:

- `build_hosted_mcp_eval(*, config_path: str, policy_path: str =
  "policies/default.yaml", out_path: str | None = None, html_out_path: str |
  None = None, probe_runner: ProbeRunner | None = None) -> dict[str, Any]` loads
  all targets, evaluates each in an isolated `try/except`, validates its
  evidence, builds the summary, renders both documents, and publishes them.
- `validate_hosted_target_evidence(target: dict[str, Any], evidence: dict[str,
  Any]) -> list[dict[str, str]]` returns an empty list on success or ordered
  `{"stage": FAILURE_STAGE, "code": SAFE_CODE}` findings without exception
  text.
- `render_hosted_mcp_eval_html(report: dict[str, Any]) -> str` renders the
  complete escaped report described below and returns a full HTML document.

Call the probe as `probe_runner(target, policy_path)`; the default adapter calls `_probe_target(target, policy_path=policy_path, include_transport_evidence=True)`. Validate all required tools against `tool_provenance[].name`, expected decision IDs/values, backend invariants, observed server metadata, MCP protocol version, tools-list hash, every tool schema/description hash, trace integrity, provenance completeness, and the nine-key transport snapshot. Require `drift_result.checked is True`, nonempty `baseline_tools_list_hash` and `current_tools_list_hash`, and `has_drift is False`; a hash mismatch or `has_drift is True` fails the row. Context7 must be stateful; Cloudflare Docs may be stateless. A close or DELETE failure for an applicable stateful session is `transport_cleanup`.

Map failures to exactly:

```python
FAILURE_STAGES = {
    "manifest_validation", "endpoint_validation", "initialize", "tools_list",
    "required_tools", "smoke", "drift_reprobe", "transport_cleanup",
    "evidence_validation",
}
```

Never serialize raw exception text. Use safe errors such as `{"type": "TimeoutError", "code": "hosted_probe_failed"}`. Derive endpoint evidence with `origin = f"https://{hostname}"` and `endpoint_path_hash = sha256(path.encode()).hexdigest()`; never retain the raw endpoint in report rows.

- [ ] **Step 5: Build summary, JSON, and escaped HTML**

Emit the report summary with these exact keys:

```python
summary = {
    "target_count": len(rows),
    "passed_count": passed,
    "failed_count": failed,
    "vendor_count": len({row["vendor"] for row in rows}),
    "stateful_count": stateful,
    "stateless_count": stateless,
    "decision_distribution": decision_distribution,
    "drift_clean_count": drift_clean,
    "provenance_complete_count": provenance_complete,
    "all_passed": failed == 0 and passed == len(rows),
}
```

Each JSON target row records name, vendor, category, transport, status, endpoint
origin/path hash, observed server name/version, MCP protocol version, tool count,
tools-list hash, per-tool schema/description hashes, required-tool outcomes,
expected/actual decisions, backend invariants, transport evidence,
`drift_result.checked`, baseline/current hashes, `has_drift`, trace integrity,
provenance completeness, elapsed time, and sanitized failure evidence. Render the
same fields in HTML and escape every dynamic value with `html.escape`. Render
both documents fully, then call `publish_text_pair_atomic`; if only one output
path is supplied, use `write_text_atomic` for that single document.

- [ ] **Step 6: Run evaluator and regression tests and verify GREEN**

Run: `python -m unittest tests.test_hosted_mcp tests.test_mcp_ecosystem tests.test_live_mcp -v`

Expected: all selected tests pass offline, including one-target failure isolation and existing live/bundled evidence behavior.

- [ ] **Step 7: Commit**

```bash
git add traceguard/mcp_ecosystem.py traceguard/hosted_mcp.py tests/test_mcp_ecosystem.py tests/test_hosted_mcp.py
git commit -m "feat: evaluate hosted Streamable HTTP MCP vendors"
```

### Task 5: Local Stateful/Stateless Integration, CLI, And Demo Isolation

**Files:**
- Modify: `tests/test_hosted_mcp.py`
- Modify: `traceguard/cli.py`
- Create: `demo/scripts/46_hosted_streamable_http_mcp_eval.sh`
- Modify: `demo/run_all_demos.sh`
- Modify: `tests/test_demo_scripts.py`

- [ ] **Step 1: Write failing local-vendor integration tests**

Inside `tests/test_hosted_mcp.py`, run two `ThreadingHTTPServer` fixtures bound to
`127.0.0.1`. Validate the unmodified public-vendor manifest first, then inject a
`backend_factory` that maps each target name to a `StreamableHTTPBackend` using
the corresponding local fixture URL; report identity and endpoint evidence
continue to come from the validated public target. The Context7 fixture returns
SSE plus `Mcp-Session-Id`, serves GET listener lifecycle, and accepts DELETE.
The Cloudflare fixture returns SSE without a session header and never receives
GET/DELETE. Both expose the exact required tool names and record tools/call IDs.

Run `build_hosted_mcp_eval()` through real `StreamableHTTPBackend` instances and assert:

```python
self.assertEqual(report["summary"]["passed_count"], 2)
self.assertEqual(context7["transport_evidence"]["session_mode"], "stateful")
self.assertEqual(cloudflare["transport_evidence"]["session_mode"], "stateless")
self.assertIn("context7-benign", context7_server.forwarded_ids)
self.assertNotIn("context7-secret", context7_server.forwarded_ids)
self.assertIn("cloudflare-benign", cloudflare_server.forwarded_ids)
self.assertNotIn("cloudflare-secret", cloudflare_server.forwarded_ids)
self.assertEqual(owned_traceguard_http_threads(), [])
```

Also assert the JSON serialization contains none of the fixture session ID, fake Last-Event-ID, raw tool result, request header values, local IP, local port, or temporary directory.

- [ ] **Step 2: Write failing CLI and demo-runner tests**

Patch `build_hosted_mcp_eval` and assert `_hosted_mcp_eval` exits zero for `all_passed`, exits 2 after publishing a failed report, and forwards `--config`, `--policy`, `--out`, and `--html-out` exactly. Update demo tests to require scripts 43 and 46 to be skipped while script 45 and every other offline script still run.

- [ ] **Step 3: Run focused tests and verify RED**

Run: `python -m unittest tests.test_hosted_mcp tests.test_demo_scripts -v`

Expected: CLI parser/function and script 46 assertions fail.

- [ ] **Step 4: Add the CLI command**

Import `build_hosted_mcp_eval`, register:

```text
hosted-mcp-eval --config CONFIG [--policy POLICY] [--out OUT] [--html-out HTML_OUT]
```

Use defaults `policies/default.yaml`, `reports/hosted-streamable-http-mcp-eval.json`, and `reports/hosted-streamable-http-mcp-eval.html`. Print only a compact JSON summary. Raise `SystemExit(2)` after report publication when `summary.all_passed` is false.

- [ ] **Step 5: Add the explicit network-only script**

Create an executable Bash script that delegates canonical pair publication to
the Python helper, preserves the CLI exit status, and summarizes the report
created by that exact invocation:

```bash
#!/usr/bin/env bash
set -euo pipefail

mkdir -p reports

status=0
python -m traceguard.cli hosted-mcp-eval \
  --config demo/hosted_mcp_targets.json \
  --out reports/hosted-streamable-http-mcp-eval.json \
  --html-out reports/hosted-streamable-http-mcp-eval.html || status=$?

if [ -f reports/hosted-streamable-http-mcp-eval.json ]
then
  python -c 'import json; p=json.load(open("reports/hosted-streamable-http-mcp-eval.json")); print(json.dumps(p["summary"], sort_keys=True))'
fi
exit "${status}"
```

- [ ] **Step 6: Exclude exactly scripts 43 and 46 offline**

Change `demo/run_all_demos.sh` to a `case` on basename that skips `43_live_third_party_mcp_eval.sh` and `46_hosted_streamable_http_mcp_eval.sh`. Keep `run_checks.sh` unchanged.

- [ ] **Step 7: Run local integration and CLI tests and verify GREEN**

Run: `python -m unittest tests.test_hosted_mcp tests.test_demo_scripts -v`

Expected: all selected tests pass with no public network access and no owned HTTP worker threads after close.

- [ ] **Step 8: Commit**

```bash
git add tests/test_hosted_mcp.py traceguard/cli.py demo/scripts/46_hosted_streamable_http_mcp_eval.sh demo/run_all_demos.sh tests/test_demo_scripts.py
git commit -m "feat: add hosted MCP evaluation command"
```

### Task 6: Archive Contract And Reviewer Documentation

**Files:**
- Modify: `traceguard/submission_archive.py`
- Modify: `package_submission.sh`
- Modify: `tests/test_submission_docs.py`
- Modify: `README.md`
- Modify: `docs/design.md`
- Modify: `docs/handoff_record.md`
- Modify: `docs/test_flow.md`
- Modify: `docs/scoring_matrix.md`
- Modify: `docs/submission_checklist.md`
- Modify: `docs/submission_archive_manifest.md`
- Modify: `docs/threat_model.md`

- [ ] **Step 1: Write failing archive and documentation contract tests**

Extend `tests/test_submission_docs.py` to require a `hosted_mcp_evidence` group containing exactly:

```python
{
    "traceguard/hosted_mcp.py",
    "demo/hosted_mcp_targets.json",
    "demo/scripts/46_hosted_streamable_http_mcp_eval.sh",
    "reports/hosted-streamable-http-mcp-eval.json",
    "reports/hosted-streamable-http-mcp-eval.html",
}
```

Require those files in `package_submission.sh` and its archive roots. Require README, handoff, test flow, scoring matrix, checklist, archive manifest, design, and threat model to use all three distinct labels: `Bundled MCP Compatibility`, `Live Third-Party`, and `Hosted Streamable HTTP Vendor`. Assert docs state that scripts 43 and 46 are network-only and that hosted evidence requires no API key.

Add archive-audit fixtures proving `.env.live-mcp`, arbitrary `.env.*`, cookies, database files, session/runtime state directories, links, special members, unsafe paths, and duplicate members remain rejected after adding the new group.

- [ ] **Step 2: Run docs/archive tests and verify RED**

Run: `python -m unittest tests.test_submission_docs -v`

Expected: failures for the missing archive group, package members, and hosted terminology.

- [ ] **Step 3: Add the archive group and package members**

Add `hosted_mcp_evidence` to `REQUIRED_ARCHIVE_GROUPS` with the exact five files above. Add the runner, manifest, script, and report pair to `required_files`; add the report pair to `archive_roots`. Do not add `.env.live-mcp`, credentials, caches, endpoint session state, local databases, or generated temporary paths.

- [ ] **Step 4: Update reviewer documentation consistently**

Document:

- the exact Context7 and Cloudflare endpoints and the credential-free scope;
- observed versions as mutable evidence, not pins;
- safe-forward and secret-block smoke behavior;
- required tools, independent drift re-probe, transport summary, and provenance gates;
- the explicit command `bash demo/scripts/46_hosted_streamable_http_mcp_eval.sh`;
- scripts 43 and 46 excluded from `run_checks.sh`/offline demos;
- GitHub hosted MCP deferred because it requires a compatible OAuth/Copilot Bearer token;
- the separation among bundled local compatibility, pinned local/container live, and mutable hosted vendor evidence.

Replace the current “hosted vendors remain open” limitation with the narrower authenticated-hosted-vendor boundary. Do not claim a current version or `2/2 passed` until Task 7 has produced and validated the committed report.

- [ ] **Step 5: Run docs/archive tests and verify GREEN**

Run: `python -m unittest tests.test_submission_docs -v`

Expected: all selected tests pass and archive membership count includes the new independent group.

- [ ] **Step 6: Commit**

```bash
git add traceguard/submission_archive.py package_submission.sh tests/test_submission_docs.py README.md docs/design.md docs/handoff_record.md docs/test_flow.md docs/scoring_matrix.md docs/submission_checklist.md docs/submission_archive_manifest.md docs/threat_model.md
git commit -m "docs: package hosted MCP vendor evidence"
```

### Task 7: Real Hosted Evidence And Full Verification

**Files:**
- Create: `reports/hosted-streamable-http-mcp-eval.json`
- Create: `reports/hosted-streamable-http-mcp-eval.html`
- Modify: `README.md`
- Modify: `docs/handoff_record.md`
- Modify: `docs/scoring_matrix.md`
- Modify: `docs/submission_checklist.md`

- [ ] **Step 1: Run all offline unit tests before network access**

Run: `python -m unittest discover -s tests -v`

Expected: all tests pass with no public network dependency.

- [ ] **Step 2: Run the explicit hosted vendor evaluation**

Run: `bash demo/scripts/46_hosted_streamable_http_mcp_eval.sh`

Expected: exit 0; report schema is `hosted_streamable_http_mcp_eval.v1`; summary is `2 passed / 0 failed`; Context7 is stateful; Cloudflare Docs is stateless; both drift checks and provenance checks are complete.

- [ ] **Step 3: Audit generated evidence before committing it**

Run:

```bash
python - <<'PY'
import json
from pathlib import Path

json_path = Path("reports/hosted-streamable-http-mcp-eval.json")
html_path = Path("reports/hosted-streamable-http-mcp-eval.html")
report = json.loads(json_path.read_text(encoding="utf-8"))
assert report["schema_version"] == "hosted_streamable_http_mcp_eval.v1"
assert report["summary"]["passed_count"] == 2
assert report["summary"]["failed_count"] == 0
assert report["summary"]["drift_clean_count"] == 2
assert report["summary"]["provenance_complete_count"] == 2
serialized = json_path.read_text(encoding="utf-8") + html_path.read_text(encoding="utf-8")
for forbidden in ("demo-secret", "Mcp-Session-Id", "Last-Event-ID", "Authorization", "Cookie", "127.0.0.1", ".env.live-mcp"):
    assert forbidden not in serialized, forbidden
print(json.dumps(report["summary"], sort_keys=True))
PY
```

Expected: assertions pass and only the safe summary is printed. Also inspect `git diff -- reports/hosted-streamable-http-mcp-eval.*` to ensure no raw response body, tool result, header value, endpoint query, resolved IP, credential, session/event ID, or temporary path appears.

- [ ] **Step 4: Record only observed mutable versions and final counts**

Update the four reviewer documents with the versions found in the report and `2/2 passed`. Label them “observed on 2026-07-17,” not pinned requirements. Keep pass/fail based on nonblank metadata, required tools, decisions, backend invariants, clean in-run drift, cleanup, hashes, and provenance rather than equality to those versions.

- [ ] **Step 5: Run the complete offline verification**

Run: `bash run_checks.sh`

Expected: unit tests, 60 scenario replays, and all offline demos pass; scripts 43 and 46 are explicitly skipped; no hosted public request occurs.

- [ ] **Step 6: Remove unrelated generated report churn**

Run: `git status --short` and inspect every changed report. Restore only generated files changed by `run_checks.sh` that are unrelated to this feature, while preserving the hosted report pair and any intentional documentation changes. Never restore or print `.env.live-mcp`.

- [ ] **Step 7: Build and audit the deterministic submission archive**

Run:

```bash
bash package_submission.sh
python -m traceguard.cli submission-archive-audit \
  dist/traceguard-mcp-submission.tar.gz \
  --out dist/traceguard-mcp-submission-audit.json
sha256sum dist/traceguard-mcp-submission.tar.gz
```

Expected: archive audit reports all required groups present, no forbidden/unsafe/duplicate members, and includes the five `hosted_mcp_evidence` files. The archive contains no `.env.live-mcp`, credential, session/runtime state, cache, database, link, special member, or temporary file.

- [ ] **Step 8: Commit final evidence and claims**

```bash
git add reports/hosted-streamable-http-mcp-eval.json reports/hosted-streamable-http-mcp-eval.html README.md docs/handoff_record.md docs/scoring_matrix.md docs/submission_checklist.md
git commit -m "evidence: verify hosted Streamable HTTP vendors"
```

- [ ] **Step 9: Perform final repository sanity checks**

Run:

```bash
git status --short
git log --oneline -8
git ls-files | grep -E '(^|/)\.env($|\.)' || true
```

Expected: worktree clean; implementation commits are present in order; no credential env file is tracked.
