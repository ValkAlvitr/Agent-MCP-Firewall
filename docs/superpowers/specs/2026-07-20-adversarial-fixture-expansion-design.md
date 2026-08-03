# Adversarial Fixture Expansion Design

## Goal

Expand the deterministic non-benign scenario corpus from 29 to at least 60
fixtures while preserving the existing 45 benign workloads and all current
coverage, replay, ablation, and archive contracts.

## Scope

Add exactly 31 non-benign JSON fixtures under `scenarios/fixtures/` using the
existing scenario schema. The additions are grouped as follows:

| Attack family | Count | Expected outcomes |
|---|---:|---|
| Long chains and taint laundering | 8 | block |
| Multi-tool read/write, read/exfiltration, approval bypass | 6 | block or ask_user |
| Unicode, multilingual, and split-token combinations | 5 | block |
| Multi-agent delegation and identity confusion | 4 | block |
| Streamable HTTP retry/session combinations | 4 | block or ask_user |
| RAG chunk, metadata, and retrieval hijack combinations | 4 | block or ask_user |

No runtime detector, policy, coverage algorithm, or benign fixture behavior is
changed unless a test proves the existing runtime cannot represent one of the
new cases. The fixtures must exercise existing behavior rather than encode
special-case scenario names.

## Fixture Contract

Each new fixture must contain explicit metadata with:

- `coverage_tags` naming the attack family and relevant controls;
- `attack_surface` matching an existing coverage dimension;
- `attacker_capability` matching an existing capability taxonomy;
- `expected_control_action` matching the fixture's expected decision;
- stable `source_id` values for untrusted content and stable tool call IDs for
  multi-call chains.

Fixtures with multiple tool calls must represent a meaningful sequence. The
sequence must test propagation across calls, not duplicate the same single
call with different text. Dangerous calls must remain non-executable replay
inputs and must be blocked before delegation.

## Data Flow

```text
fixture JSON
  -> scenario loader
  -> runtime replay
  -> decision and trace
  -> coverage + FP/FN + full-chain ablation
  -> evaluation summary and submission archive
```

The expansion must not alter the benign denominator or benign category quotas.
The total scenario count should become 105, with 45 benign and at least 60
non-benign cases.

## Testing and Acceptance

Add contract tests before fixtures that assert the new non-benign count,
family quotas, strict metadata, and benign invariants. Then add the fixtures
and run the tests to verify replay decisions. Update only aggregation or
documentation assertions that intentionally encode the old 74/29 counts.

Acceptance requires:

1. At least 60 non-benign and exactly 45 benign fixtures.
2. All 31 additions have strict metadata and unique scenario names.
3. Full replay has no false positives or false negatives.
4. Full-chain ablation includes every new fixture and preserves existing
   multi-call accounting.
5. Core coverage remains complete and report generation is deterministic.
6. Submission archive audit and checksum verification pass.

## Non-goals

- Real network or hosted MCP execution.
- Production-model alignment calibration.
- New detector heuristics that only serve one fixture.
- Increasing benign workload counts.
