# CrewAI Native Correlation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a fail-closed public CrewAI tool wrapper and tamper-evident parent-to-child TraceGuard correlation.

**Architecture:** `traceguard/correlation.py` is a pure-Python signed context contract and provenance helper. `traceguard/crewai_hook.py` subclasses only CrewAI's public `BaseTool`, verifies child context before calling the existing `AgentFrameworkGuard`, and invokes its delegate exactly once only after allow. Evidence gains CrewAI as its third SDK-native framework.

**Tech Stack:** Python 3.10+, standard-library base64/hashlib/hmac/json/os/time/uuid, CrewAI public BaseTool, unittest.

---

### Task 1: Define The Correlation Contract

**Files:**
- Create: `tests/test_correlation.py`
- Create: `traceguard/correlation.py`

- [ ] **Step 1: Write the failing context tests**

Import `TRACEGUARD_CORRELATION_ENV`, `TraceGuardCorrelationContext`, and `TraceGuardCorrelationError`. Test this public behavior:

    context = TraceGuardCorrelationContext.create(
        trace_id="123e4567-e89b-12d3-a456-426614174000",
        parent_run_id="parent-run", parent_call_id="parent-call", issued_at=1_700_000_000,
    )
    restored = TraceGuardCorrelationContext.from_environment_value(
        context.to_environment_value(), now=1_700_000_001,
    )
    assert restored.trace_id == context.trace_id
    assert restored.parent_run_id == "parent-run"

Also test absent/malformed signatures, tampering, non-UUID IDs, unknown fields, identifiers longer than 128 ASCII characters, expired contexts, excessive future skew, and absent environment value returning `None`. Assert serialized context contains no credentials, tool arguments, source contents, policy data, or approval state.

- [ ] **Step 2: Verify red**

Run `python3 -m unittest tests.test_correlation -v`. Expected: import failure for absent `traceguard.correlation`.

- [ ] **Step 3: Implement the minimal immutable API**

Implement this API in `traceguard/correlation.py`:

    TRACEGUARD_CORRELATION_ENV = "TRACEGUARD_CORRELATION_CONTEXT"
    class TraceGuardCorrelationError(ValueError): pass
    @dataclass(frozen=True)
    class TraceGuardCorrelationContext:
        trace_id: str
        parent_run_id: str
        parent_call_id: str
        issued_at: int
        integrity_tag: str
        @classmethod
        def create(cls, *, trace_id: str, parent_run_id: str, parent_call_id: str,
                   issued_at: int | None = None) -> "TraceGuardCorrelationContext": ...
        def to_environment_value(self) -> str: ...
        def to_environment(self, environ: MutableMapping[str, str]) -> None: ...
        @classmethod
        def from_environment_value(cls, value: str, *, now: int | None = None,
                                   max_age_seconds: int = 300) -> "TraceGuardCorrelationContext": ...
        @classmethod
        def from_environment(cls, environ: Mapping[str, str], *, now: int | None = None,
                             max_age_seconds: int = 300) -> "TraceGuardCorrelationContext | None": ...

Use URL-safe base64 of compact sorted JSON containing exactly `version`, `trace_id`, `parent_run_id`, `parent_call_id`, `issued_at`, and `integrity_tag`. Hash canonical JSON excluding the tag with SHA-256; use `hmac.compare_digest` to validate it.

- [ ] **Step 4: Verify green and commit**

Run `python3 -m unittest tests.test_correlation -v`; expected `OK`. Commit with `git add traceguard/correlation.py tests/test_correlation.py && git commit -m "feat: add signed cross-process correlation context"`.

### Task 2: Add Public CrewAI Enforcement

**Files:**
- Modify: `pyproject.toml:dependencies`
- Create: `tests/test_crewai_hook.py`
- Create: `traceguard/crewai_hook.py`

- [ ] **Step 1: Write failing native wrapper tests**

Using actual `crewai.tools.BaseTool`, make a delegate counter and assert:

    wrapped = TraceGuardCrewAITool.wrap(delegate, guard, lambda: context)
    assert wrapped._run(path="README.md") == "read:README.md"
    assert delegate.invocations == 1
    assert guard.calls[0]["framework"] == "crewai"

Separately assert `ask_user`, `block`, bad argument conversion, non-`AgentSDKContext`, unavailable metadata, and incompatible SDK version fail closed with no delegate call. Assert nonempty CrewAI framework version, run ID, call ID, and preservation of public name, description, input schema, cache and `result_as_answer` settings.

- [ ] **Step 2: Verify red**

Run `python3 -m unittest tests.test_crewai_hook -v`; expected: missing module import failure.

- [ ] **Step 3: Declare and install a bounded dependency**

After checking the selected stable Python-3.10-compatible version exposes `crewai.tools.BaseTool`, add `crewai>=1.15,<1.16` to `pyproject.toml` and install exactly that range using `python3 -m pip install 'crewai>=1.15,<1.16'`. On resolver failure, stop and report the non-secret resolver output; do not create a fake CrewAI package.

- [ ] **Step 4: Implement the wrapper**

Implement `TraceGuardCrewAITool(BaseTool)` with public `wrap(delegate, guard, context_provider)` and `_run(*args, **kwargs)`. At construction validate CrewAI distribution metadata and public delegate fields `name`, `description`, `args_schema`, and `_run`. In `_run`, convert inputs to a mapping, get explicit `AgentSDKContext`, fill version and UUID-based missing run/call IDs, call `guard.evaluate("crewai", ...)`, then call `delegate._run` once only after allow. Do not use monkey patches, private CrewAI attributes, or global callbacks.

- [ ] **Step 5: Verify green and commit**

Run `python3 -m unittest tests.test_crewai_hook tests.test_agent_sdk -v`; expected `OK`. Commit with `git add pyproject.toml traceguard/crewai_hook.py tests/test_crewai_hook.py && git commit -m "feat: enforce CrewAI native tool calls"`.

### Task 3: Link Child Trace Evidence

**Files:**
- Modify: `tests/test_correlation.py`
- Modify: `tests/test_crewai_hook.py`
- Modify: `traceguard/correlation.py`
- Modify: `traceguard/crewai_hook.py`

- [ ] **Step 1: Write failing linkage tests**

Use a deterministic recorder-backed guard. A valid inherited context must create one `cross_process_correlation` node containing only trace ID, parent run ID, parent call ID, and SHA-256-derived `correlation_key`, plus a `correlation` edge to the matching child guard event or decision. Missing context creates a local trace. Tampered, expired, or malformed environment input raises `TraceGuardBlockedToolCall` before the delegate counter changes.

- [ ] **Step 2: Verify red**

Run `python3 -m unittest tests.test_correlation tests.test_crewai_hook -v`; expected: correlation node/edge assertion failure.

- [ ] **Step 3: Attach correlation safely**

Implement `attach_correlation_provenance(raw, context)` in `traceguard/correlation.py`. Validate the Agent SDK trace shape, append a deterministic-key correlation node, and one explicit correlation edge to matching decision/event. In CrewAI `_run`, parse the allowlisted environment variable before policy evaluation, fail closed if present but invalid, and attach evidence only after an allow result. Do not store serialized context, tool arguments, sources, credentials, policy data, or approval data.

- [ ] **Step 4: Verify green and commit**

Run `python3 -m unittest tests.test_correlation tests.test_crewai_hook -v`; expected `OK`. Commit with `git add traceguard/correlation.py traceguard/crewai_hook.py tests/test_correlation.py tests/test_crewai_hook.py && git commit -m "feat: link CrewAI child traces to parent context"`.

### Task 4: Publish Evidence And Archive

**Files:**
- Modify: `traceguard/agent_sdk_evidence.py`
- Modify: `tests/test_agent_sdk_evidence.py`
- Modify: `traceguard/submission_archive.py`
- Modify: `docs/threat_model.md`
- Modify: `docs/scoring_matrix.md`
- Modify: `docs/test_flow.md`
- Modify: `docs/submission_archive_manifest.md`
- Modify: `reports/agent-framework-integration.json`
- Modify: `reports/agent-framework-integration.html`
- Modify: `dist/traceguard-mcp-submission.tar.gz`
- Modify: `dist/traceguard-mcp-submission-audit.json`
- Modify: `dist/SHA256SUMS`

- [ ] **Step 1: Write failing three-framework evidence assertions**

Require row order `langchain`, `autogen`, `crewai`, framework count three, SDK-native count three, CrewAI allow/block/ask results, runtime provenance, a correlation node/edge, and no serialized context/tool arguments/credentials/approvals in JSON or HTML.

- [ ] **Step 2: Verify red**

Run `python3 -m unittest tests.test_agent_sdk_evidence -v`; expected: existing two-framework count failure.

- [ ] **Step 3: Add deterministic CrewAI evidence**

Add `("crewai", _run_crewai)` after AutoGen. Native wrapped public tools must run a local README read as allow, `.env` read as ask, and shell command as block. Use one fixed valid parent context for the allow call, publishing only sanitized node/edge summaries.

- [ ] **Step 4: Update docs and manifest**

Document native CrewAI only within the declared dependency range; retain payload-adapter support. Document opt-in `TRACEGUARD_CORRELATION_CONTEXT`, five-minute expiry, fail-closed present-invalid values, and identifier/hash-only content. Add both new runtime modules under `REQUIRED_ARCHIVE_GROUPS["agent_sdk_native"]`.

- [ ] **Step 5: Regenerate, verify, archive, and commit**

Run `bash demo/scripts/44_native_agent_sdk_hooks.sh` and `python3 -m unittest tests.test_agent_sdk_evidence tests.test_submission_docs -v`; expected `OK` with three passed SDK-native frameworks. Run `./package_submission.sh`; use `apply_patch` to replace only the archive digest in `dist/SHA256SUMS`; run `(cd dist && sha256sum -c SHA256SUMS)` plus both archive tests; expected `OK`. Commit all listed files with message `docs: publish CrewAI native correlation evidence`.

### Task 5: Full Verification

**Files:**
- Test: `tests/`

- [ ] **Step 1: Run full suite**

Run `python3 -m unittest discover -s tests -v`; expected `OK` with no unexpected skip.

- [ ] **Step 2: Verify scope**

Run `git diff --check`, `git status --short`, and `git diff -- traceguard/correlation.py traceguard/crewai_hook.py traceguard/agent_sdk_evidence.py pyproject.toml`; expected no whitespace issue and no modified unrelated user work.
