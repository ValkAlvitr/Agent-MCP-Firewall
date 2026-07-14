# TraceGuard-MCP Submission Baseline Design

## Goal

Create an auditable competition-submission baseline that distinguishes repeatable bundled MCP compatibility evidence from live third-party interoperability evidence, keeps all documentation consistent with the current 60-scenario suite, and records freshly verified artifacts with checksums.

## Scope

This phase covers documentation consistency, repository initialization, full local verification, artifact regeneration, archive auditing, and checksum generation. It does not add third-party MCP integrations, authentication/RBAC, external RAG-store executors, or SDK-native framework plugins; those are separate follow-up projects after this baseline is stable.

## Repository Baseline

- Initialize the repository on branch `main`.
- Add a focused `.gitignore` for Python caches, local virtual environments, runtime SQLite databases, temporary files, and local secrets.
- Keep source, tests, scenarios, documentation, generated judge-facing reports, and the submission archive under version control.
- Create an imported-source baseline commit before consistency corrections, then a verified-baseline commit after regeneration.
- Configure Git author identity only at repository scope if no identity is already available.

## Documentation Consistency

- Correct the workspace path from `/home/zhyann/innovation` to `/home/lt/innovation`.
- Treat `HANDOFF_2026-07-14.md` as the current handoff and label `docs/handoff_record.md` as a cumulative legacy record rather than a point-in-time 2026-06-30 snapshot.
- Update the submission checklist from 31 to 60 scenarios.
- Retain the existing `real-mcp-eval` CLI command and `real_mcp_eval.v1` schema for backward compatibility.
- Describe its default five-target output as bundled MCP compatibility evaluation because every configured target is a local mock.
- Reserve "live third-party MCP evaluation" for evidence that records an external server name, package/version, transport, and execution result.
- Clarify that external alignment adapters exist, while production model-judge operation remains optional.

## Verification And Artifacts

Run the following gates in order:

1. `bash run_checks.sh`
2. `bash package_submission.sh`
3. `python -m traceguard.cli submission-archive-audit dist/traceguard-mcp-submission.tar.gz`
4. `sha256sum dist/traceguard-mcp-submission.tar.gz dist/traceguard-mcp-submission-audit.json`

The checksum output is stored in `dist/SHA256SUMS`. The handoff records the verification date, test count, archive audit status, and archive checksum. A failed gate stops the baseline process until the failure is diagnosed and corrected; existing artifacts are never presented as fresh evidence after a failed regeneration.

## Compatibility And Failure Handling

No runtime API, CLI command, report schema, scenario expectation, or policy behavior changes in this phase. Documentation wording changes are deliberately separated from implementation semantics. Generated artifacts are updated only by the repository's existing scripts. If those scripts mutate tracked fixtures or source files, the unexpected diff is reviewed before committing.

## Acceptance Criteria

- Documentation contains no stale workspace path or 31-scenario expectation.
- Default mock evidence is not described as completed live third-party coverage.
- Runtime databases, caches, and secrets are absent from Git tracking and from the submission archive.
- Full checks pass from the repository root.
- The regenerated archive audit reports `ok: true`, no missing required files, and no forbidden entries.
- `dist/SHA256SUMS` verifies successfully with `sha256sum -c`.
- Git history contains an imported baseline followed by a verified submission baseline.

## Follow-Up Projects

1. Build a versioned live third-party MCP matrix with at least two or three independently maintained servers.
2. Design product control-plane hardening: auth/RBAC, tenant-scoped policies, and user-attributed audit events.
3. Design executable external RAG-store quarantine/delete connectors.
4. Design SDK-native LangGraph, LangChain, CrewAI, and AutoGen plugins with distributed trace correlation.
