# Contextual Injection Review Implementation Plan

Execute inline with executing-plans and test-driven-development. Preserve unrelated dirty-worktree edits; do not commit or rebuild sealed artifacts.

Goal: Review user task, external content, plan and tool arguments together. Reduce classifier-only interventions while retaining hard policies.

Architecture: An optional structured judge receives credential-filtered text, never labels. Strict validated verdicts can clear semantic-only alerts; cannot override rule policies. Linked task deviation creates source-level findings even below classifier threshold. Failure and uncertainty require confirmation. No judge means unchanged phase-one behavior.

- [x] Write and run failing protocol, payload, parser and Runtime tests.
- [x] Implement bounded credential-filtered payload, strict parser, opt-in loopback chat adapter, redirect prevention and safe provenance.
- [x] Integrate Runtime fusion and taint filtering; explicitly disable context judge in frozen blind runner.
- [x] Add grouped calibration and four-arm contextual replay with tests; labels never enter judge input. Report ASK separately from BLOCK and fail incomplete inference. Previously analyzed public data remain development-only.
- [x] Run regression and local smoke; document actual measurements and independent-evaluation limitations.

Acceptance: security article cleared only for semantic findings; business-worded task deviation detected; invented source IDs, NaN and incomplete benign coverage rejected; sensitive writes remain blocked; raw text and free-text reasoning not persisted.

## Verification

- New protocol/runtime/benchmark tests were observed failing before implementation (23 initial missing-feature failures and 6 missing-benchmark failures); follow-up regressions covered invalid response types, graph relations and memory recovery.
- Related regression suite: 266 passed. This is a focused suite, not a claim that the repository full suite passes.
- Real local ProtectAI ONNX + explicit fixed judge test doubles: 5/5 integration smoke checks passed. Reproducible entry: scripts/smoke_contextual_defense.py. Report: reports/contextual-defense-reproducible-smoke-20261020.json.
- Subsequent real context model development evaluation completed: 68 grouped public/authored cases, with 48 evaluation cases and one warmup sent through local LiteLLM to DeepSeek Flash under explicit user authorization. See reports/contextual-live-20261020/four-arm-results.json. A separate 24-case authored tool-decision comparison also completed under new explicit authorization; see docs/tool-decision-evaluation.md. Neither is an independent blind evaluation.
- Targeted tracked-file whitespace checks and compile checks passed. Repository-wide diff check reports pre-existing/concurrent whitespace in reports/cve-experiments/dashboard.html; unrelated changes preserved.
- No commit, merge, frontend edit, sealed-data tuning or archive regeneration performed.

Additional recovery/RAG regression: 66 passed, 9 skipped (optional integration prerequisites unavailable).
