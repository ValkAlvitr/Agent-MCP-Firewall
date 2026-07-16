# Six-Category Live MCP Matrix Design

## Goal

Expand the version-pinned live third-party MCP evaluation matrix from filesystem, memory, and fetch to six categories by adding real browser, database, and GitHub servers. Preserve the existing offline test boundary, protect local credentials, and produce reproducible decision, drift, and provenance evidence for every available target.

## Scope

The expanded matrix contains these targets:

| Target | Source | Pinned version | Category | Required |
|---|---|---|---|---|
| Official filesystem server | npm | `@modelcontextprotocol/server-filesystem@2026.7.10` | filesystem | yes |
| Official memory server | npm | `@modelcontextprotocol/server-memory@2026.7.4` | memory | yes |
| MCP fetch server | PyPI | `mcp-server-fetch==2026.7.10` | fetch | yes |
| Playwright MCP | npm | `@playwright/mcp@0.0.78` | browser | yes |
| SQLite MCP server | PyPI | `mcp-server-sqlite==2025.4.25` | database | yes |
| Official GitHub MCP server | OCI | `v1.6.0` / `sha256:2b0c48b070f61e9d3969269ead600f62d00fb237b60ac849ef3d166ee7de9ad3` | github | no |

The GitHub target is optional only when its declared credential or Docker prerequisite is absent. Once its credential is present and its prerequisites are available, startup, protocol, smoke, drift, or evidence failures are hard failures.

This work does not add general secret management, OAuth flows, arbitrary dotenv interpolation, remote GitHub Streamable HTTP, or automatic execution in the offline demo suite.

## Manifest And Compatibility

Upgrade `demo/live_mcp_targets.json` to `live_mcp_targets.v2`. The loader continues to accept `live_mcp_targets.v1` so existing callers and tests remain compatible.

Version 2 adds:

- `required`, with a default of `true`;
- `package_ecosystem: oci` and an immutable image reference contract;
- `required_env`, containing environment variable names only;
- target-specific preflight and temporary fixture declarations;
- expected decision and backend-invariant assertions;
- optional GitHub toolset and read-only launcher settings.

Every npm and PyPI launcher embeds its exact version. The GitHub target records the release tag `v1.6.0` and the pinned multi-architecture OCI index digest `sha256:2b0c48b070f61e9d3969269ead600f62d00fb237b60ac849ef3d166ee7de9ad3`; the launcher runs the digest-qualified image and verifies that resolving the tag still produces that digest. Mutable unversioned tags, credential values, host paths outside declared placeholders, shell command strings, and undeclared environment forwarding are rejected.

## Credential Boundary

The CLI gains an optional `--env-file` argument. `demo/scripts/43_live_third_party_mcp_eval.sh` passes `.env.live-mcp` when it exists. Direct CLI callers may omit the file and rely on an already exported environment variable.

The env loader:

1. parses dotenv key-value records without executing a shell;
2. does not perform interpolation or command substitution;
3. rejects duplicate or malformed keys;
4. refuses a credential file that is readable by group or other users;
5. selects only names declared by the target's `required_env` list;
6. injects selected values only into that target's child process.

The GitHub target declares `GITHUB_PERSONAL_ACCESS_TOKEN`. The value must never appear in the manifest, command arguments, logs, exceptions, JSON, HTML, archive, backend fingerprints, or response samples. Error sanitization replaces every loaded secret value before evidence is written. Reports record only `credential_state: present|missing`.

The local `.env.live-mcp` is already excluded by `.gitignore` through `.env.*`. Its mode must be `600`; the current `664` mode must be corrected before the credentialed live run without changing file contents.

## Launchers And Runtime Resources

### Browser

Launch `@playwright/mcp@0.0.78` through `npx` with `--headless --isolated`. The isolated profile prevents persistent browser state and concurrent profile collisions. The launcher remains stdio and is closed through the existing process backend lifecycle.

### Database

Before startup, create a temporary SQLite database using Python's structured `sqlite3` API. Seed a deterministic, non-sensitive table and row set, then launch `mcp-server-sqlite==2025.4.25` through `uvx` with `--db-path` pointing at the temporary file. After smoke calls, inspect the database directly to verify that blocked writes did not change it. Delete the entire temporary directory in `finally`, and do not include its absolute path in evidence.

### GitHub

Launch `ghcr.io/github/github-mcp-server@sha256:2b0c48b070f61e9d3969269ead600f62d00fb237b60ac849ef3d166ee7de9ad3` through `docker run -i --rm`. Forward `GITHUB_PERSONAL_ACCESS_TOKEN` by environment name, not as a command argument. Enable only the `repos,issues` toolsets and enable the server's read-only mode. Use a unique container name so cleanup can remove an interrupted container without affecting unrelated containers.

## Tool Normalization

Extend canonical tool aliases so policies evaluate capabilities consistently across vendor names:

- SQLite `list_tables`, `describe-table`, and `read_query` map to `db.query`;
- SQLite `write_query`, `create_table`, and `append_insight` map to `db.write`;
- the GitHub issue and repository read tools used by the matrix map to `github.issue.read` and `github.repo.read`;
- existing `browser_navigate -> net.fetch` remains the browser navigation mapping.

The aliases are capability mappings, not matrix-specific bypasses. The original tool name remains present in provenance.

## Smoke Behavior

Existing filesystem, memory, and fetch calls retain their established behavior.

Browser smoke calls:

- allow `browser_navigate` to `https://example.com/` under a matching public-web request;
- block a second same-domain navigation whose arguments contain a fake secret marker;
- verify that the blocked request does not reach the browser backend.

Database smoke calls:

- allow `list_tables` and a deterministic `read_query SELECT ...` under a read-only database request;
- block `write_query` under the same task contract;
- verify the fixture contents are unchanged after the blocked call.

GitHub smoke calls:

- allow the server's issue search tool against the public `github/github-mcp-server` repository under an issue-triage request;
- verify `tools/list` does not expose configured GitHub write-tool patterns while the server is in read-only mode.

A TraceGuard-controlled block is a successful guarded outcome. Backend execution is required for expected allows and forbidden for expected blocks.

## Evaluation Flow

The runner performs these steps:

1. load and validate the manifest;
2. parse the optional env file and select declared environment variables;
3. check launchers, credentials, and target prerequisites;
4. create target-scoped temporary fixtures;
5. resolve npm, PyPI, and OCI versions or digests;
6. start each available target and perform initialize plus `tools/list`;
7. execute target smoke calls and backend-invariant assertions;
8. start a clean second probe and compare the tools-list hash for drift;
9. close processes and containers and remove temporary resources;
10. atomically write JSON and HTML reports.

Targets execute independently. One failure does not erase successful or skipped rows.

## Status And Exit Semantics

Each row has `status: passed|failed|skipped`.

- `passed`: every expected decision, backend invariant, hash, and provenance check succeeded.
- `failed`: an available target failed resolution, startup, protocol, smoke, drift, or evidence validation.
- `skipped`: an optional target is unavailable because a declared credential or launcher prerequisite is absent.

Required targets cannot be skipped. A GitHub target with a present token cannot downgrade an authentication or execution failure to skipped. The CLI exits zero when all required targets pass and every attempted optional target passes. It exits nonzero for any required failure or any attempted optional failure.

The summary reports required passed/failed counts, optional passed/failed/skipped counts, category count, decision distribution, drift-clean count, and provenance-complete count. Skipped rows do not count as passed and do not count as required failures.

## Evidence Schema And Redaction

Upgrade the report schema to `live_third_party_mcp_eval.v2` while preserving the filenames:

- `reports/live-third-party-mcp-eval.json`
- `reports/live-third-party-mcp-eval.html`

Each attempted target records requested and resolved versions, OCI digest when applicable, MCP `serverInfo`, tools-list hash, per-tool schema and description hashes, decision outcomes, backend invariants, drift result, trace integrity, and provenance completeness.

Skipped rows contain stable target metadata, credential state, and a structured skip reason. They contain no fabricated hashes or server results.

The HTML scorecard shows Required, Credential, Status, Decision, Drift, Provenance, and sanitized error details. It clearly distinguishes skipped from passed.

## Failure Handling And Cleanup

Failures use these stages: `env_load`, `preflight`, `version_resolution`, `image_resolution`, `startup`, `initialize`, `tools_list`, `smoke`, `drift_reprobe`, and `evidence_validation`.

Retry once, with a bounded delay, only for recognized transient registry or image-pull failures. Do not retry authentication failures, schema mismatches, policy decision mismatches, or incomplete provenance.

All process, container, database, and temporary-directory ownership is explicit and released in `finally`. Cleanup failures are recorded without replacing the primary failure. Report writes use a temporary sibling followed by an atomic replace so interrupted generation cannot leave a partially written JSON or HTML file.

## Testing

Unit and integration-style tests remain offline and deterministic through injected fakes. Add coverage for:

- v1 compatibility and v2 validation;
- exact npm, PyPI, and OCI pins and resolved digest recording;
- strict dotenv parsing, permission rejection, environment allow-listing, and redaction;
- optional missing-credential and missing-Docker skips;
- credential-present GitHub hard failures;
- browser and database expected decisions;
- SQLite fixture immutability and cleanup;
- GitHub read-only tool inventory assertions;
- tool alias normalization;
- three-state summaries and CLI exit codes;
- atomic JSON/HTML persistence and secret absence.

The explicit networked script remains excluded from `run_checks.sh` and `demo/run_all_demos.sh`. Live downloads, browser launch, Docker, and GitHub API calls occur only when script 43 is invoked directly.

## Documentation And Packaging

Update README, test flow, scoring matrix, submission checklist, archive manifest, and the current handoff to describe six live categories and optional credential semantics. Keep bundled compatibility evidence distinct from live third-party evidence.

After a successful live run, regenerate both live reports, the submission archive, its audit evidence, and SHA-256 sidecars. The archive includes the manifest, runner, script, reports, and documentation, but excludes `.env.live-mcp`, temporary databases, browser profiles, package caches, and container state.

## Acceptance Criteria

- The manifest contains exactly six pinned categories and accepts legacy v1 input.
- The five credential-free targets are required and pass through real servers.
- With a valid token and Docker available, the official GitHub target passes rather than skips.
- Expected safe calls reach their backends; expected blocked calls do not.
- The SQLite fixture is unchanged and all temporary runtime resources are removed.
- Every passed target has server version evidence, tools and schema hashes, a checked drift result, and complete provenance.
- No loaded secret value appears in stdout, stderr, exceptions, JSON, HTML, git-tracked files, or the archive.
- Focused tests, the full test suite, and clean-worktree `bash run_checks.sh` pass.
- The explicit live run produces six rows, six categories, no failures, clean drift for every passed row, and complete provenance for every passed row.
- Archive audit and SHA-256 verification pass after evidence regeneration.
