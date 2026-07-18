# Authenticated Multi-User SOC/RBAC Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add local password authentication, revocable SQLite bearer sessions, and audited three-role RBAC to the existing TraceGuard Console without introducing multi-tenancy or external IAM.

**Architecture:** A focused `traceguard/auth.py` module owns PBKDF2 password hashes, token hashing, session validation, and role decisions. `AuditStore` owns idempotent auth tables and persistence; `server.py` applies one authentication guard before protected API handlers and records auth events. Existing trace/session/provenance APIs remain unchanged behind the guard, while a small auth UI/API flow supports local login.

**Tech Stack:** Python 3 standard library (`hashlib`, `hmac`, `secrets`, `http.cookies`), SQLite, `http.server`, `unittest`, deterministic offline JSON evidence.

---

### Task 1: Define auth and RBAC tests

**Files:**
- Create: `tests/test_auth.py`
- Create: `tests/test_auth_evidence.py`
- Modify: `tests/test_server.py` to add protected-route integration tests.

- [ ] **Step 1: Write failing unit tests for password/session primitives**

Cover hash format/verification, wrong-password failure, token hash non-reversibility, expiry/revocation, disabled user rejection, and role permissions. Use temporary SQLite paths and fixed test clock injection; never assert or persist a real token value in evidence.

- [ ] **Step 2: Write failing server tests**

Start `_make_handler` with a temporary DB and auth configuration. Assert `/api/health` is anonymous, protected `/api/summary` returns 503 before bootstrap, login returns 200 after bootstrap, invalid login returns generic 401, `/api/auth/me` returns only safe identity fields, logout revokes access, and header/cookie conflicts return 401.

- [ ] **Step 3: Write failing RBAC matrix tests**

For each role, exercise representative routes: developer read/simulate allowed and policy/MCP/setup/recovery writes forbidden; security reviewer approvals/recovery/SOC read allowed and policy/MCP/user writes forbidden; admin user/config/policy/setup actions allowed. Assert 401 vs 403 and that auth event summaries contain no token/password/session raw values.

- [ ] **Step 4: Run focused tests to verify failure**

Run: `python -m unittest tests.test_auth tests.test_auth_evidence -v`

Expected: FAIL because auth primitives, tables, middleware, and evidence builder do not exist.

- [ ] **Step 5: Commit the red tests**

```bash
git add tests/test_auth.py tests/test_auth_evidence.py tests/test_server.py
git commit -m "test: define authenticated rbac contract"
```

### Task 2: Implement password and session primitives

**Files:**
- Create: `traceguard/auth.py`
- Test: `tests/test_auth.py`

- [ ] **Step 1: Implement deterministic hash/verify APIs**

Provide `hash_password(password, *, iterations=...)`, `verify_password(password, encoded_hash)`, `new_session_token()`, `hash_session_token(token)`, and `role_allows(role, method, path)`. Encode algorithm, iterations, salt and digest in a versioned string; reject malformed or excessive parameters without exceptions escaping the API.

- [ ] **Step 2: Implement session validation**

Use a small immutable result object containing user id, username, role, and session id. Validate token hash, enabled user, revoked/expired timestamps, and update `last_seen_at` only after successful validation. Use `hmac.compare_digest` for digest comparisons.

- [ ] **Step 3: Run primitive tests**

Run: `python -m unittest tests.test_auth -v`

Expected: PASS for hash, token, expiry, revocation, disabled-user, malformed-input, and role matrix tests.

- [ ] **Step 4: Commit primitives**

```bash
git add traceguard/auth.py tests/test_auth.py
git commit -m "feat: add password and session primitives"
```

### Task 3: Add SQLite auth migration and bootstrap lifecycle

**Files:**
- Modify: `traceguard/store.py` schema initialization and auth persistence methods.
- Modify: `traceguard/server.py` handler factory/configuration.
- Test: `tests/test_auth.py`, `tests/test_server.py`.

- [ ] **Step 1: Add idempotent tables and indexes**

Create `users`, `auth_sessions`, and `auth_events` with foreign keys, unique username/token hash indexes, and safe timestamp columns. Existing databases must open without data loss and repeated initialization must be a no-op.

- [ ] **Step 2: Add store methods**

Implement bootstrap admin creation from explicit `TRACEGUARD_AUTH_BOOTSTRAP_USERNAME` and `TRACEGUARD_AUTH_BOOTSTRAP_PASSWORD` values supplied by the server configuration; create only when no users exist. Add user lookup/create/disable, session create/revoke/lookup, and redacted auth-event insertion/listing.

- [ ] **Step 3: Add configuration validation**

Require both bootstrap values together, reject blank/short passwords, never log their values, and expose only `auth_configured` in health/setup summaries. Test environments may pass explicit values directly to `_make_handler` without process-global mutation.

- [ ] **Step 4: Run migration tests**

Run: `python -m unittest tests.test_auth tests.test_store -v`

Expected: PASS for fresh and legacy SQLite databases, idempotent migration, bootstrap/no-bootstrap behavior, and redacted auth events.

- [ ] **Step 5: Commit migration**

```bash
git add traceguard/store.py traceguard/server.py tests/test_auth.py tests/test_store.py
git commit -m "feat: persist users and auth sessions"
```

### Task 4: Protect Console APIs and add login/logout/me endpoints

**Files:**
- Modify: `traceguard/server.py` authentication guard, routing, cookie/header parsing, and auth endpoints.
- Modify: `tests/test_server.py` integration coverage.
- Modify: `traceguard/reporting.py` or console HTML helper only where login state controls rendering.

- [ ] **Step 1: Add request authentication guard**

Authenticate every `/api/*` route except `/api/health` and `/api/auth/login`; reject simultaneous bearer and cookie credentials. Return JSON `{\"error\": \"authentication_required\"}` for 401, `{\"error\": \"forbidden\"}` for 403, and `{\"error\": \"auth_not_configured\"}` for 503.

- [ ] **Step 2: Implement auth endpoints**

`POST /api/auth/login` returns a one-time token and safe user summary, sets an HttpOnly/SameSite cookie for browser clients, and records only a redacted success/failure event. `POST /api/auth/logout` revokes the current session. `GET /api/auth/me` returns safe identity fields.

- [ ] **Step 3: Apply route-level RBAC**

Use a single route policy table for read/write endpoints so every existing handler is covered. Keep `/api/health` anonymous read-only; require developer read access for reports/sessions/simulation; reviewer access for approvals/recovery/SOC export; admin access for users, policy writes, MCP/config/setup writes and scenario promotion.

- [ ] **Step 4: Add minimal Console login state**

Render a login form when no session is present, store no token in localStorage or HTML, call `/api/auth/login`, then reload protected panels. Add logout and current-role display using `/api/auth/me`; do not rewrite the existing Console layout.

- [ ] **Step 5: Run server tests**

Run: `python -m unittest tests.test_server tests.test_auth_evidence -v`

Expected: PASS for anonymous health, login/logout/me, 401/403/503, cookie/header parsing, full role matrix, and protected existing routes.

- [ ] **Step 6: Commit server integration**

```bash
git add traceguard/server.py traceguard/reporting.py tests/test_server.py tests/test_auth_evidence.py
git commit -m "feat: protect console with authenticated rbac"
```

### Task 5: Publish deterministic auth evidence and docs

**Files:**
- Create: `traceguard/auth_evidence.py`
- Create: `demo/scripts/49_authenticated_soc_rbac_eval.sh`
- Create: `reports/authenticated-soc-rbac-eval.json`
- Create: `reports/authenticated-soc-rbac-eval.html`
- Modify: `docs/scoring_matrix.md`, `docs/deploy.md`, `docs/design.md`, `README.md`, `SUBMISSION.md`.
- Test: `tests/test_auth_evidence.py`, `tests/test_demo_scripts.py`.

- [ ] **Step 1: Build the evidence contract**

Generate `authenticated_soc_rbac_eval.v1` with schema/version, configured roles, route decision counts, login/logout/expiry/revocation cases, auth-event redaction checks, and migration result. Evidence must contain no password, bearer token, raw session id, private path or temporary port.

- [ ] **Step 2: Add deterministic offline demo**

The script uses a temporary SQLite DB and fixed credentials only inside the process, exercises all three roles and protected routes, writes JSON/HTML atomically, and exits nonzero on any failed invariant. It must not read `.env.*`, call public network endpoints, or enter live/hosted MCP scripts.

- [ ] **Step 3: Update current docs**

Document local bootstrap configuration, role boundaries, 401/403/503 behavior, evidence redaction and offline execution. Replace the current “no auth/RBAC” claim with the implemented scope while leaving historical plans/specs unchanged.

- [ ] **Step 4: Run evidence tests**

Run: `bash demo/scripts/49_authenticated_soc_rbac_eval.sh` and `python -m unittest tests.test_auth_evidence tests.test_demo_scripts -v`.

Expected: deterministic byte-stable JSON/HTML, all role cases pass, and redaction checks pass.

- [ ] **Step 5: Commit evidence/docs**

```bash
git add traceguard/auth_evidence.py demo/scripts/49_authenticated_soc_rbac_eval.sh reports/authenticated-soc-rbac-eval.json reports/authenticated-soc-rbac-eval.html docs README.md SUBMISSION.md
git commit -m "docs: publish authenticated soc rbac evidence"
```

### Task 6: Full verification, archive update, and handoff

**Files:**
- Modify: `package_submission.sh` archive required groups for auth evidence.
- Modify: `HANDOFF_2026-07-18.md` with final auth/RBAC facts.
- Modify: `dist/traceguard-mcp-submission.tar.gz`, `dist/traceguard-mcp-submission-audit.json`, `dist/SHA256SUMS` through scripts.

- [ ] **Step 1: Run the complete offline suite**

Run: `python -m unittest discover -s tests -v` and `bash run_checks.sh`.

Expected: all tests pass, auth demo 49 passes, and network scripts 43/46/48 remain skipped.

- [ ] **Step 2: Rebuild and audit archive**

Run `bash package_submission.sh`, `python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz`, and `(cd dist && sha256sum -c SHA256SUMS)`. Expected: `ok=true`, no forbidden/unsafe/duplicate entries, and auth evidence group complete.

- [ ] **Step 3: Record handoff**

Update the current handoff with auth schema/version, role matrix, evidence result, test count, archive count and credential boundaries. Do not include bootstrap password, token, raw session id, private paths or temporary IDs.

- [ ] **Step 4: Commit final artifacts**

```bash
git add package_submission.sh HANDOFF_2026-07-18.md dist reports
git commit -m "chore: finalize authenticated soc rbac evidence"
```

