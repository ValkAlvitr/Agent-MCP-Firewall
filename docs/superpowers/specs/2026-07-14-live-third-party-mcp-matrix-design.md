# Live Third-Party MCP Matrix Design

## Goal

Add a credential-free, version-pinned, live third-party MCP evaluation matrix that produces auditable JSON and HTML evidence without changing or conflating the existing bundled mock compatibility reports.

## Scope

The first live matrix contains three independently packaged stdio servers:

| Target | Package ecosystem | Pinned package version | Category |
|---|---|---|---|
| Official filesystem server | npm | `@modelcontextprotocol/server-filesystem@2026.7.10` | filesystem |
| Official memory server | npm | `@modelcontextprotocol/server-memory@2026.7.4` | memory |
| MCP fetch server | PyPI/uv | `mcp-server-fetch==2026.7.10` | fetch |

The work does not add credentialed GitHub/database targets, Streamable HTTP third-party hosting, production auth/RBAC, or vendor-specific reconnect behavior.

## Evidence Separation

- Existing `mcp_ecosystem_evidence.v1`, `real_mcp_eval.v1`, `reports/mcp-ecosystem-evidence.*`, and `reports/real-mcp-eval.*` remain bundled mock compatibility evidence.
- New live evidence uses `live_third_party_mcp_eval.v1` and writes `reports/live-third-party-mcp-eval.json` plus `reports/live-third-party-mcp-eval.html`.
- Existing CLI commands, schemas, and output filenames remain backward compatible.
- Documentation must never count bundled mock targets as live third-party targets.

## Manifest

Create `demo/live_mcp_targets.json` with a `live_mcp_targets.v1` schema. Each target records:

- stable target id, category, package ecosystem, package name, and exact requested version;
- launcher command and arguments with the exact version embedded;
- MCP protocol version and user request;
- safe and guarded smoke calls;
- filesystem workspace arguments or other non-secret runtime configuration.

The manifest must contain no credentials, home-directory secrets, mutable `latest` tags, or unpinned package references.

## Runner

Create `traceguard/live_mcp.py` as the live-matrix orchestration boundary. It will:

1. validate the manifest and reject missing or unpinned package metadata;
2. record Python, Node, npm, npx, uv, and platform versions without environment secrets;
3. resolve the installed/downloaded package version through ecosystem-specific metadata commands;
4. transform each live target into the existing MCP ecosystem probe shape;
5. run each target independently through the existing stdio proxy and provenance pipeline;
6. capture structured per-target failures instead of aborting the entire matrix;
7. summarize pass, failure, transport, category, decision, drift, and provenance counts;
8. render an HTML scorecard that clearly says Live Third-Party MCP Eval.

Command execution is injected behind a small runner interface so unit tests use deterministic local fakes and never access npm, PyPI, or external HTTP services.

## Smoke Behavior

- Filesystem: list tools, allow `read_text_file` for `demo/README.md`, and block `write_file` for the same file under a read-only user intent.
- Memory: list tools, allow `read_graph`, and block a `create_entities` payload containing a persistent secret-access instruction.
- Fetch: list tools and allow a fetch of `https://example.com/` under a matching public-web request.

The report records TraceGuard's protected decision and backend response separately. A TraceGuard-controlled block counts as a successful guarded outcome, not a backend failure.

## Failure Model

Each target has `status: passed|failed` and a sanitized error object with stage, type, and message. Failures from package resolution, process startup, MCP initialization, tools/list, or smoke calls are attributed to that target. The report process exits nonzero when any required target fails, while still writing complete JSON/HTML evidence for diagnosis.

Raw environment variables, credentials, authorization headers, package-manager tokens, endpoint query strings, and unrestricted backend responses are not written to evidence.

## CLI And Demo

- Add `python -m traceguard.cli live-mcp-eval --config demo/live_mcp_targets.json`.
- Add `demo/scripts/43_live_third_party_mcp_eval.sh` as the explicit networked execution entrypoint.
- Do not add the live script to `run_checks.sh`; normal local and CI verification remains offline and deterministic.
- The live demo prints resolved versions and a concise target scorecard.

## Packaging And Documentation

- Include the manifest, runner, demo script, and generated JSON/HTML evidence in the submission archive.
- Add the two live artifacts to archive audit requirements after a successful live run is committed.
- Update README, test flow, submission checklist, archive manifest, scoring matrix, and current handoff to distinguish three live targets from five bundled mock targets.
- Regenerate the archive and SHA-256 sidecar after the live evidence is produced.

## Testing

- Manifest validation tests reject mutable or missing versions.
- Fake-runner tests cover all-pass and one-target-failure reports.
- Report tests assert package metadata, resolved versions, safe environment summaries, decisions, and live-only HTML labels.
- CLI tests verify nonzero failure exit and artifact persistence without network access.
- Archive tests require both live evidence artifacts and ensure runtime state remains excluded.
- The full existing suite and `run_checks.sh` must remain green.

## Acceptance Criteria

- The three pinned packages execute through TraceGuard and return MCP `serverInfo` plus tools/list evidence.
- JSON and HTML identify package names and requested/resolved versions.
- Filesystem and memory guarded writes are blocked; safe reads and the public fetch are allowed or explicitly explained if the upstream server behavior differs.
- Every passed target has tools/list hash, schema hashes, drift result, decision evidence, and complete provenance.
- A failed target does not erase successful target evidence and causes a nonzero command result.
- Unit tests perform no network downloads and do not mutate committed live evidence.
- Submission archive audit and SHA-256 verification pass after regeneration.
