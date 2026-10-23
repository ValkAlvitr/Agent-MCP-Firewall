# Defense Chain View Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let operators open one live attack from Security Overview and review its recorded provenance, alignment, calls, impacts, and conclusion in a dedicated Defense Chain page.

**Architecture:** Add a small browser-side module that converts the selected controlled-attack event and its persisted `evidence.trace` into an event-scoped view model. Extend the existing vanilla-JS navigation and event drawer, then render that model in one page using the existing ECharts provenance graph patterns and timeline styling. Keep the current authenticated `/api/controlled-attacks` data path and verify that it continues to return the selected record's complete trace.

**Tech Stack:** Python `unittest`, browser JavaScript, Node.js built-in test runner, ECharts already loaded by the demo.

---

## Files and Responsibilities

- Create `demo/defense-chain.js`: pure conversion of one dashboard event into trace nodes, edges, source/token evidence, calls, results, attempted targets, actual effects, and conclusion fields. Export the same API for browser use and Node tests.
- Modify `demo/traceguard-demo.html`: load `defense-chain.js` before `traceguard-demo.js` and add the first-level `防御链路` navigation button.
- Modify `demo/auth_server.py`: include the new JavaScript asset in the demo's no-store static asset allowlist.
- Modify `demo/traceguard-demo.js`: retain the selected event ID, expose the event drawer action, register and render the new page, and draw the event-specific DAG and timeline.
- Modify `demo/traceguard-demo.css`: style the page summary, evidence sections, call detail rows, and responsive graph/timeline surfaces in the current visual system.
- Modify `tests/test_demo_auth.py`: assert that authenticated controlled-attack polling returns persisted trace data without leaking it to unauthenticated callers.
- Create `tests/frontend/test_defense_chain.test.js`: verify trace-to-view-model behavior, missing data behavior, directed-edge filtering, blocked calls, and attempted-versus-actual impacts.
- Modify `tests/test_attack_stream.py`: verify `run_model_attack_round` persists the trace and call evidence in each controlled attack row.

## Task 1: Preserve and Verify the Attack Trace Contract

**Files:**
- Modify: `tests/test_attack_stream.py`
- Modify: `tests/test_demo_auth.py`
- Modify: `demo/run_attack_stream.py` only if the test demonstrates that a model Trace or requested tool arguments are dropped before persistence.

- [x] **Step 1: Add a persistence regression test**

Add a test using a temporary SQLite path and an injected `scenario_runner` that returns an evaluated block with a semantic trace, tool arguments, and a tool-call node. Call `run_model_attack_round(1, run_id="stream-trace", db_path=..., scenarios=["indirect_injection"], scenario_runner=runner)`, then load the row through `AuditStore.list_controlled_attacks()` and assert `row["evidence"]["trace"]` retains the node, `row["evidence"]["tool_arguments"]` retains the requested arguments, and `backend_tool_calls == 0`.

- [x] **Step 2: Run the focused test and confirm the contract**

Run: `python -m unittest tests.test_attack_stream -v`

Expected: PASS for the model-mode trace persistence test. If it fails because adaptation or persistence drops trace details, keep the test and fix only that data path before proceeding.

- [x] **Step 3: Verify authenticated event polling returns the stored trace**

Extend the existing controlled-attack endpoint test in `tests/test_demo_auth.py` with an injected row whose `evidence.trace` contains a `semantic_alignment` node, then GET `/api/controlled-attacks` under the authenticated session and assert that exact node is present in the returned attack record. Keep the existing unauthenticated 401 assertion.

- [x] **Step 4: Run the endpoint regression test**

Run: `python -m unittest tests.test_demo_auth -v`

Expected: PASS, with the authenticated response retaining the nested trace and the unauthenticated request remaining rejected.

- [ ] **Step 5: Commit the data-contract test changes** — Deferred: keep feature changes reviewable in the current workspace; preserve unrelated user edits.

```bash
git add tests/test_attack_stream.py tests/test_demo_auth.py demo/run_attack_stream.py
git commit -m "test: preserve controlled attack trace evidence"
```

Only include `demo/run_attack_stream.py` if Step 2 proves a production change is necessary.

## Task 2: Add an Event-Scoped Trace View Model

**Files:**
- Create: `demo/defense-chain.js`
- Create: `tests/frontend/test_defense_chain.test.js`

- [x] **Step 1: Define the model contract with failing tests**

Create Node tests around the browser event shape, where `event.controlled_attack.evidence.trace` contains the source, detection, attribution, alignment, tool-call, policy, and decision nodes. Assert that `buildModel(event)` returns the selected event/trace IDs, filters edges whose endpoints are absent, exposes recorded token span fields, sorts timeline nodes by timestamp, and records tool arguments.

Add these safety assertions:

```javascript
test('blocked tool call has no fabricated result or actual effect', () => {
  const model = buildModel(blockedAttackEvent);
  assert.equal(model.calls[0].executionStatus, 'blocked_before_backend');
  assert.equal(model.results.length, 0);
  assert.deepEqual(model.actualEffects, []);
  assert.ok(model.attemptedTargets.length > 0);
});

test('event without a trace is unavailable rather than borrowed from another view', () => {
  assert.equal(buildModel({ id: 'event-without-trace' }).traceStatus, 'missing');
});

```

- [x] **Step 2: Run tests to verify the missing module fails**

Run: `node --test tests/frontend/test_defense_chain.test.js`

Expected: FAIL because `demo/defense-chain.js` has not been created.

- [x] **Step 3: Implement the minimal trace adapter**

Implement `buildModel(event)` in `demo/defense-chain.js`. Read only the selected event's `controlled_attack.evidence.trace`; preserve each node payload as recorded; derive sources, semantic alignment, calls, tool results, token spans, decision, execution state, and available target hints from those nodes. Return empty arrays and `traceStatus: "missing" | "incomplete"` where required data is absent. A target from a blocked call belongs to `attemptedTargets`, never `actualEffects`; add a result only for a real `tool_result` node.

Expose `buildModel` as both `window.TraceGuardDefenseChain.buildModel` and `module.exports.buildModel` so browser code and Node tests exercise the same implementation.

- [x] **Step 4: Run the view-model tests**

Run: `node --test tests/frontend/test_defense_chain.test.js`

Expected: PASS, including blocked-call and missing-trace cases.

- [ ] **Step 5: Commit the trace adapter and tests** — Deferred: keep feature changes reviewable in the current workspace; preserve unrelated user edits.

```bash
git add demo/defense-chain.js tests/frontend/test_defense_chain.test.js
git commit -m "feat: add defense chain trace model"
```

## Task 3: Connect the Overview Event to the Defense Chain Page

**Files:**
- Modify: `demo/traceguard-demo.html`
- Modify: `demo/auth_server.py`
- Modify: `demo/traceguard-demo.js`
- Modify: `tests/test_demo_auth.py`

- [x] **Step 1: Add a navigation contract test**

Extend the authenticated demo page test to assert the served HTML contains the `防御链路` navigation entry and loads `defense-chain.js` before `traceguard-demo.js`. Fetch `GET /defense-chain.js` under the same session and assert HTTP 200 plus `Cache-Control: no-store`. Extend its served-script assertions to check for the `defense-chain` page registration and the event-scoped `查看完整链路` action.

- [x] **Step 2: Run the focused page test to verify it fails**

Run: `python -m unittest tests.test_demo_auth.AuthServerTests.test_register_protects_dashboard_and_logout_revokes_session -v`

Expected: FAIL on the missing navigation entry or script include.

- [x] **Step 3: Implement selection and navigation**

Add the first-level menu entry and `pageTitles["defense-chain"]`. Keep the selected event ID in page state. In `openEvent(id)`, show a `查看完整链路` button only for a controlled attack event; its delegated action handler stores that exact event ID and calls `navigate("defense-chain")`. Register `pages["defense-chain"]` and resolve its event from `state.events` by ID. Direct navigation without a selected event renders an empty state. Load `defense-chain.js` before the main demo script so its browser API exists when pages initialize. Add `/defense-chain.js` to `demo/auth_server.py`'s static no-store path set.

Do not use attack category to select one of the rotating static `alignmentScenarios`, and do not change the existing `cap-alignment` rotation behavior.

- [x] **Step 4: Run focused navigation tests**

Run: `python -m unittest tests.test_demo_auth.AuthServerTests.test_register_protects_dashboard_and_logout_revokes_session -v`

Expected: PASS with navigation and script ordering assertions.

- [ ] **Step 5: Commit navigation wiring** — Deferred: keep feature changes reviewable in the current workspace; preserve unrelated user edits.

```bash
git add demo/traceguard-demo.html demo/auth_server.py tests/test_demo_auth.py
# Stage only the defense-chain hunks from demo/traceguard-demo.js; keep pre-existing user hunks unstaged.
git commit -m "feat: link attack events to defense chain"
```

## Task 4: Render the Full Chain, DAG, and Conclusion

**Files:**
- Modify: `demo/traceguard-demo.js`
- Modify: `demo/traceguard-demo.css`
- Modify: `tests/frontend/test_defense_chain.test.js`

- [x] **Step 1: Add focused rendering checks for actual and absent evidence**

Extend the Node test with a `renderMarkup(model)` contract. Assert the returned markup includes event summary, selected trace alignment, source identity and span, tool arguments, attempted/actual impact labels, and a final conclusion. For a blocked event, assert “阻断前未执行 / 无真实返回” appears and no result section appears; for a fixture with a real `tool_result`, assert only its recorded payload appears. Keep the graph mount element in the markup so ECharts can attach after page insertion.

- [x] **Step 2: Run the view-model tests to verify missing behavior**

Run: `node --test tests/frontend/test_defense_chain.test.js`

Expected: FAIL because `renderMarkup` has not been implemented.

- [x] **Step 3: Render one evidence page from the selected model**

Implement and export `renderMarkup(model)` from `demo/defense-chain.js`. Build the page from these sections in order: event header and decision; trigger source and token attribution; intent, plan, and semantic alignment; DAG mount and chronological sequence; call arguments and any actual results; attempted targets versus completed effects; final conclusion. Use the existing provenance graph layout and edge styling, but pass the selected trace explicitly so acceptance evidence and another live trace cannot leak into the view. Render relationships only when both endpoint IDs exist. Give each event-scoped SVG graph a unique marker ID.

Add this test using a fixture with one real `tool_result` node:

```javascript
test('only a recorded tool_result is rendered as a tool return', () => {
  const model = buildModel(eventWithToolResult);
  assert.match(renderMarkup(model), /Recorded return payload/);
});
```

Show “阻断前未执行 / 无真实返回” when the selected call was blocked and no `tool_result` exists. For MCP, child Agent, filesystem, network, Git, or credential targets that are not represented in the trace, show “本次链路未记录” rather than inferring their presence. Keep redacted source evidence redacted and display recorded tokenizer, token offsets, source identity/trust, and evidence hash.

- [x] **Step 4: Add compact responsive styling**

Add styles for the page sections, evidence key/value rows, call argument blocks, scrollable graph, and event sequence. Reuse current `.panel`, `.provenance-case`, `.provenance-chart`, and `.provenance-time-row` conventions. At widths below 700px, stack summary fields, preserve horizontal DAG scrolling, and keep event IDs and tool arguments wrapping within their containers.

- [x] **Step 5: Run focused frontend model and Python integration tests**

Run: `node --test tests/frontend/test_defense_chain.test.js`

Expected: PASS for selected-trace alignment, source spans, tool details, graph edges, return handling, and incomplete data.

Run: `python -m unittest tests.test_attack_stream tests.test_demo_auth -v`

Expected: PASS for attack trace persistence, authenticated retrieval, event navigation contract, and existing authentication behavior.

- [ ] **Step 6: Commit the page rendering** — Deferred: keep feature changes reviewable in the current workspace; preserve unrelated user edits.

```bash
git add demo/traceguard-demo.js demo/traceguard-demo.css tests/frontend/test_defense_chain.test.js
git commit -m "feat: render live defense chain evidence"
```

## Task 5: Browser Verification and Regression Gate

**Files:**
- Modify: none unless verification finds a feature defect.

- [x] **Step 1: Run syntax and focused automated checks**

Run: `node --check demo/defense-chain.js && node --check demo/traceguard-demo.js`

Expected: exit 0 with no syntax diagnostics.

Run: `python -m unittest tests.test_attack_stream tests.test_demo_auth -v`

Expected: all selected tests pass.

- [x] **Step 2: Start the authenticated demo and exercise the real flow**

Start the authenticated demo with `bash demo/run_authenticated_demo.sh`, log in at `http://127.0.0.1:8766`, and run `python demo/run_attack_stream.py --rounds 1 --count 1` with a configured LiteLLM provider/model. Open an evaluated controlled attack from Security Overview and select “查看完整链路”. Confirm the exact event ID and trace ID appear, the DAG has the recorded source-to-decision relationships, the sequence is chronological, the selected trace's alignment is shown, and a blocked call has no tool result or claimed completed side effect. A provider refusal or model turn without an attack call is not a successful defense-chain smoke case; verify it shows an explicit not-evaluated state instead.

- [x] **Step 3: Check desktop and narrow viewport behavior**

At desktop width and a 390-pixel mobile viewport, verify the menu remains reachable, summary text and argument blocks do not overflow, and the DAG can be panned without obscuring the conclusion or sequence.

- [x] **Step 4: Run the full relevant suite**

Run: `python -m unittest tests.test_attack_stream tests.test_demo_auth tests.test_security_boundaries -v`

Expected: all tests pass with no authentication, redaction, or controlled-attack regression.

- [x] **Step 5: Review only the feature diff**

Run: `git diff --check -- demo/traceguard-demo.html demo/auth_server.py demo/traceguard-demo.js demo/traceguard-demo.css demo/defense-chain.js tests/test_attack_stream.py tests/test_demo_auth.py tests/frontend/test_defense_chain.test.js` and `git status --short`.

Expected: no whitespace errors in feature files; original user changes remain intact and no generated reports or unrelated files are added to feature commits.

## Coverage Review

- Overview event action and selected-record navigation: Task 3.
- Multi-source category, trace token ownership, alignment, tool details, and conclusion: Tasks 2 and 4.
- Actual MCP/Agent nodes and DAG edges, with missing nodes not invented: Tasks 2 and 4.
- Attempted versus completed impact and truthful blocked-call result state: Tasks 2 and 4.
- Empty/missing trace behavior and authentication: Tasks 1 through 3.
- Desktop/mobile usability and regression verification: Task 5.

## Execution evidence (2026-10-20)

- Implementation completed in the current workspace on `feature/defense-chain-view`; no merge or push requested. Existing user edits were preserved.
- Default CLI model run against an isolated database produced a genuine candidate attack and BLOCK with zero backend calls. Authenticated Chromium opened that exact event and rendered 17 nodes / 43 causal edges, sequence diagram, arguments, and the blocked/no-return state.
- An additional model run covered indirect injection (controlled replay blocked) and memory injection (model resisted; no attack call). A separate isolated runtime memory fixture verified memory-source rendering without presenting that fixture as a model-generated attack.
- Browser cases covered empty selection, absent Trace, two identical scenario names in the same run with distinct Trace IDs, source-specific evidence, graph reset, node detail selection, chapter navigation, and 390px viewport containment.
- Frontend regression tests cover event scope, source attribution, cycle/incomplete evidence, exact trace/call matching, blocked MCP execution records, and conservative impact claims.
- User instructions/confirmed execution take precedence over additional workflow approval questions. No further confirmation needed for this implementation.

### Final verification

- `node --test tests/frontend/test_defense_chain.test.js`: 22 passed.
- `python -m unittest tests.test_attack_stream tests.test_demo_auth tests.test_security_boundaries`: 51 passed.
- Both frontend scripts passed `node --check`; feature diff passed whitespace checks.
- Independent read-only code review found two boundary issues (session-order-only trace membership and array file targets); both were reproduced, fixed, covered by regression tests, and rechecked by the reviewer with no remaining findings.
- Authenticated Chromium verified five selection cases, including two same-run/same-scenario records, complete DAG fit on desktop, graph scrolling on 390px viewport, missing Trace, actual runtime memory source and CLI indirect injection evidence. No JavaScript errors.
- Usage and evidence boundaries documented in `demo/defense-chain-guide.md`.
