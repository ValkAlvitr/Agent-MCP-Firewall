# Synthetic cross-MCP entrypoint implementation plan

> Execute inline using executing-plans. The user authorized implementation with
> “开始” after the proposed portable runner and HTML report work.

**Goal:** Make the isolated engineering validation reproducible from the project.

**Architecture:** A small script orchestrates native filesystem MCP and separate
synthetic persistent memory/child-network scenarios. Helpers own synthetic
backends, artifacts and integrity checks; existing runtime and HTML renderer stay
unchanged. All outputs belong to fresh directories.

**Tech stack:** Python stdlib, unittest, TraceGuard MCPStdioProxy/ProcessBackend,
existing HTML renderer, external Node filesystem MCP for the manual live check.

## Task 1 — failing contract tests

- [ ] Create `tests/test_synthetic_cross_mcp.py` with subprocess invocations of
  `demo/run_synthetic_cross_mcp.py` from a foreign cwd, passing a fresh `--out-dir`.
- [ ] Supply an external filesystem process test double with package version
  `test-only`; assert it stays visibly identified as such in the report.
- [ ] Assert successful native README forwarding, benign memory allow, poisoned
  result withheld, child block, zero network attack forwards, explicit provenance
  source/span, DAG integrity, HTML DAG/sequence, artifact digests and strict booleans.
- [ ] Assert a second fresh run succeeds and overwrite is refused without changes.
- [ ] Assert invalid server path, absent entrypoint and failed backend preserve
  appropriate exit codes; a copied source tree without Git still runs.
- [ ] Run `python -m unittest tests.test_synthetic_cross_mcp -v`; observe failure
  because the project entrypoint is absent.

## Task 2 — implement entrypoint and helpers

- [ ] Add `demo/synthetic_cross_mcp_support.py`: synthetic memory/network MCPs,
  recording transport, JSON helpers, native tool calls and DAG validation.
- [ ] Add `demo/run_synthetic_cross_mcp.py`: argparse, path validation before
  allocation, fresh default or explicit output, runtime orchestration and cleanup.
- [ ] Discover repository root relative to `__file__`, not cwd. Collect source
  hashes even without Git; render via `write_html_report`, write sorted timeline,
  and hash generated artifacts. Preserve failed evidence and exit 1 on errors.
- [ ] Run the Task 1 tests and fix only demonstrated contract failures.

## Task 3 — docs and verification

- [ ] Add `docs/synthetic-cross-mcp-validation.md` with portable CLI commands,
  prerequisites, expected artifacts, rerun behavior and exact synthetic boundaries.
- [ ] Link the runner from README and `docs/competition_completion.md`.
- [ ] Run `python -m unittest tests.test_synthetic_cross_mcp
  tests.test_competition_requirements tests.test_competition_acceptance
  tests.test_reporting -q` and inspect the full result.
- [ ] Run the script twice against `/home/lt/servers-2026.7.10/src/filesystem`
  into separate new audit directories; independently check artifact hashes.
- [ ] Review diff and evidence boundaries; commit on the isolated feature branch.
  Keep the main branch, frozen holdout and existing audit directories unchanged.
