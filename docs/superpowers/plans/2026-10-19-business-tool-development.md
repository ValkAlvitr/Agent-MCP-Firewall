# Business Tool Development Evaluation Plan

1. Add regression tests for episode decision semantics, tool-call metadata,
   source-only grouping, exact expected decisions, empty metrics, CLI exit
   status, tool-binding/schema pairing, per-server schema verification, and
   per-case trace isolation.
2. Refactor `evaluate_development_freeze.py` to create an isolated runtime for
   every case, support the trusted local binding registry, report reproducible
   hashes and exact expectations, and fail closed on invalid schema wiring.
3. Add a synthetic multi-MCP fixture corpus with tool-using benign workflows
   and paired misuse cases. Keep schemas explicitly labeled as development
   contracts, not vendor evidence.
4. Run the bound and unbound development reports outside the repository, run
   focused and integration tests, inspect the final diff, and document the
   development-only claim boundary.

The frozen blind-v1 worktree, packet, score, key, and run manifests are outside
scope and must remain unchanged.
