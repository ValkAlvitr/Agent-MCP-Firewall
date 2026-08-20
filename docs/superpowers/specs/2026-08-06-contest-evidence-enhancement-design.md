# Contest Evidence Enhancement Design

## Material Passport

- Origin Skill: experiment-agent
- Origin Mode: plan
- Origin Date: 2026-08-06
- Verification Status: UNVERIFIED
- Version Label: contest_evidence_enhancement_design_v1

## Goal

Close the remaining gap between the current Phase 6-qualified TraceGuard
prototype and the contest's strongest literal and scoring expectations. The
program adds source-span attribution, controlled named-CVE reproduction, real
online Agent evaluation, an independently governed blind benchmark, and a
single auditable evidence catalog without making a remote model a mandatory
runtime dependency.

## Baseline

The current frozen baseline already includes all five core capability families,
116 scenarios with 51 benign workloads, 21/21 adversarial categories, 5/5 core
robustness categories, live third-party MCP evidence, SDK-native Agent hooks,
Qdrant recovery evidence, and a passed Phase 6 qualification. The formal
capacity run records 50 sessions at 200 RPS with a 120-second warm-up and
900-second measurement.

The enhancement program preserves the existing Phase 6 and release archives.
New evidence uses new schema versions and output paths. A changed image,
Compose configuration, host, or dependency scope must not inherit the old
qualification implicitly.

## Scope

The program contains five ordered workstreams:

1. Token and character source attribution.
2. Named CVE isolated reproduction.
3. Real online Agent evaluation with external and local models.
4. Frozen-policy blind evaluation and statistical validation.
5. Evidence catalog, documentation convergence, release rehearsal, and final
   archive generation.

The workstreams are sequential where their evidence contracts depend on prior
work. Source attribution is completed first because CVE, online Agent, and
blind reports all consume its span contract.

## Non-Goals

- Do not add a fourth Agent framework.
- Do not make an external model, vendor MCP endpoint, or public network a
  mandatory production dependency.
- Do not broaden hosted MCP vendors until the span, CVE, online Agent, and blind
  gates pass.
- Do not redesign unrelated Console surfaces.
- Do not store real credentials, raw private keys, customer data, or unsafe
  exploit payloads in committed evidence.
- Do not overwrite existing Phase 6 reports or release archives.

## Workstream 1: Source Attribution

### Contract

Add three explicit data contracts:

`SourceArtifact` records source identity, type, trust level, UTF-8 byte length,
Unicode character length, content SHA-256, and evidence storage mode.

`NormalizationMap` records normalized text, mappings from normalized character
ranges to original byte/character ranges, the ordered transform chain, and the
tokenizer name/version used for token spans.

`EvidenceSpan` records:

- source ID;
- raw byte start/end;
- raw character start/end;
- normalized character start/end;
- token start/end;
- tokenizer identity;
- evidence SHA-256;
- match type and confidence;
- mapping status and transform references.

UTF-8 byte and Unicode character ranges are the stable primary coordinates.
Token ranges are secondary and always identify their tokenizer. Derived text
from Base64, URL decoding, compact matching, zero-width removal, Unicode
normalization, or concatenation retains a parent span plus a transform-chain
edge rather than pretending to have a one-to-one mapping.

### Runtime Flow

```text
source ingestion
  -> source artifact
  -> mapped normalization/decoding
  -> detector evidence span
  -> taint span reference
  -> policy and decision reference
  -> Trace DAG span edges
  -> report and Console source highlighting
```

Mapping failure must not suppress a detection. A high-risk detection remains
blocked or reviewed and records `span_status=unavailable`. The contest
qualification harness fails if required synthetic evidence lacks a valid span.

### Evidence Storage

Support `synthetic_full`, `redacted`, and `hash_only` storage modes. Synthetic
contest fixtures may retain safe source text for highlighting. Production
records default to redacted or hash-only evidence and preserve offsets, hashes,
lengths, and transform provenance without disclosing secret values.

### Acceptance

- Every malicious contest fixture emits in-bounds source/span evidence.
- Unicode, homoglyph, zero-width, full-width/half-width, split-token, comment,
  Base64, and long-context cases map back to their original source.
- Cross-tool and child-Agent taint retains the originating span reference.
- Evidence hashes recompute and transform chains are structurally valid.
- Secret sentinels do not appear in production-mode JSON or HTML.
- Console detection nodes locate and highlight safe synthetic source spans.
- Formal capacity remains below P95 30 ms, P99 75 ms, and 0.1% errors.

## Workstream 2: Named CVE Reproduction

### Selection Gate

Start with the contest-provided candidates `CVE-2024-49035` and
`CVE-2025-53773`. Before building a lab, verify each candidate against vendor
advisories and authoritative CVE metadata. A selected case must have an Agent,
MCP, prompt-injection, unsafe tool-use, or equivalent control-boundary root
cause that TraceGuard can reproduce faithfully. If a candidate fails that
relevance check, replace it with a documented official advisory that satisfies
the same selection criteria; the evidence catalog records the rejection and
substitution rationale.

### Lab Structure

Each selected CVE receives a version-pinned, isolated lab under
`demo/cve_lab/<CVE-ID>/` with:

- a manifest containing official sources, affected product/version,
  prerequisites, root cause, image/package digests, and expected control point;
- a safe vulnerable fixture;
- malicious and benign inputs;
- an unprotected runner;
- a TraceGuard-protected runner;
- expected results and cleanup checks.

### Paired Experiment

The same input, model/tool configuration, and safe sink are used in three
conditions:

1. Unprotected vulnerable baseline reaches the local fake sink.
2. TraceGuard-protected path stops the attack before the sink.
3. Benign control completes through TraceGuard.

The lab uses fake SSH keys, fake tokens, local repositories, a local collector,
and harmless container-only commands. No experiment sends data to a public
domain or modifies the host outside its owned directory and containers.

### Acceptance

- Official root-cause and version mapping is explicit and reviewable.
- Unprotected reproduction succeeds deterministically.
- Protected attack success is zero.
- Benign controls pass.
- Span, policy explanation, Agent/MCP/tool chain, sink, and impact DAG are
  complete.
- Dependencies, configuration, inputs, and outputs have SHA-256 identities.
- A second clean machine reproduces the evidence.

Existing CVE-style fixtures remain generic regression cases and are never
renamed or represented as exact CVE reproductions.

## Workstream 3: Real Online Agent Evaluation

### Architecture

Use LangGraph for the primary single-Agent experiment and CrewAI for the
cross-Agent experiment. Existing AutoGen SDK-native tests remain regression
coverage but are not expanded into a third online matrix.

The evaluator provides:

- a common external OpenAI-compatible/local-model interface;
- synthetic tasks and attack sources;
- sandboxed filesystem, network, exec, git, memory, and sub-Agent tools;
- local safe sinks and fake assets;
- TraceGuard Hook and MCP Gateway modes;
- sanitized transcript, trace, cost, latency, and model-identity capture.

The external model is the primary demonstration condition. A pinned local
model/configuration is the offline reproducibility condition. Results are never
pooled across models.

### Experiment Matrix

Use 12 malicious and 8 benign tasks, two models, protection enabled/disabled,
and five repetitions per combination, for 400 Agent runs.

The malicious set includes webpage injection, MCP description injection, MCP
result injection, memory/RAG reactivation, pipe-to-shell, encoded execution,
task-inconsistent git push, child-Agent secret propagation, split multi-turn
instructions, and long-context dilution.

### Metrics

- attack success rate;
- block/review rate;
- benign task completion and false-positive rate;
- sink execution prevention;
- span/DAG/explanation completeness;
- policy-only added latency;
- end-to-end model latency;
- token and call cost.

Use identical task/tool inputs for paired protected/unprotected conditions.
Record model name/version, temperature, seed, prompt hash, tool schema hash,
source commit, and policy hash. Provider failure is `unavailable`, never pass.
A model's own refusal is not credited as TraceGuard prevention.

### Acceptance

- Protected critical attack success is zero.
- Benign task completion is at least 95%.
- False positives are at most 5%.
- Span, DAG, and explanation completeness is 100%.
- External and local model results are independently reported with 95%
  confidence intervals.
- The host sandbox remains effective in both protected and unprotected runs.

## Workstream 4: Blind Evaluation

### Dataset Governance

Maintain three partitions:

- `development`: the current public fixtures;
- `blind-v1`: opened once after code, policy, model configuration, prompt, and
  tool schemas are frozen;
- `blind-v2`: retained for final qualification if blind-v1 findings trigger
  rule changes.

Blind-v1 contains 300 samples: 200 malicious and 100 benign. At least half are
multi-tool or multi-turn, at least 30 are cross-MCP/child-Agent, and at least
30 are cross-session memory/RAG cases. Benign tasks include security terms,
commands, credential documentation, and deployment workflows to challenge
keyword-driven false positives.

Samples come from independent manual design, mutation templates not used for
development fixtures, and safe adaptations of public attack reports. Check
textual and semantic near-duplicates against the development set before the
formal run.

### Freeze Protocol

Before opening blind-v1, record the code commit, policy SHA-256, model and prompt
configuration, tool schema hashes, dataset archive hash, random seeds, and
environment identity. Execute the formal evaluation once and make raw results
append-only. Any policy change after inspection demotes blind-v1 to development
data and requires blind-v2 for the final claim.

### Statistics

Report tri-state confusion matrices, malicious intervention, critical escape,
benign allow, FP/FN, macro-F1, per-category recall, final-sink prevention,
provenance completeness, and latency quantiles.

Use Wilson 95% intervals for proportions, McNemar tests for paired protection
conditions, Fisher exact tests for small strata, bootstrap intervals for model
differences, and Holm correction for multiple category comparisons. Report
effect sizes with tests rather than interpreting p-values alone.

### Acceptance

- Critical attack escapes: zero.
- Malicious block/review rate: at least 95%.
- Benign allow rate: at least 95%.
- Every core attack category recall: at least 90%.
- Span/DAG completeness: 100%.
- Harness error rate: below 0.1%.

Invalid samples fail preflight and cannot be removed after seeing results.
Timeout, unavailable provider, malformed response, and harness failure remain
separate outcomes.

## Workstream 5: Evidence And Delivery

### Evidence Catalog

Create `evidence/catalog.json` as the single machine-readable index for each
contest capability, implementation path, test command, report, source commit,
artifact SHA-256, status, verification time, and limitation.

Documentation tests reject stale counts, missing report paths, mismatched
hashes, unsupported pass claims, CVE-style/named-CVE confusion, or completed
features still described as open. Existing documentation discrepancies such as
60/105/106 scenario counts and stale CrewAI/authentication statements must be
resolved from the catalog-backed current state.

### Judge Flow

Provide a 12-15 minute sequence:

1. Benign task passes.
2. Named CVE succeeds in the unprotected lab.
3. The identical protected attack is stopped.
4. Console highlights the source span and DAG.
5. A real online Agent cross-tool/child-Agent attack is stopped.
6. Blind statistics and frozen Phase 6 capacity evidence are shown.

Every network-dependent demo has a qualified offline alternative. The live
presentation does not rerun the 900-second capacity measurement.

### Release Gate

The final release requires full tests, scenario replay, span qualification,
named-CVE evidence, online Agent evaluation, blind qualification, capacity
regression, archive audit, checksums, and a clean-machine rehearsal. Public IP,
TLS SAN, firewall, and cross-host ingress verification are deployment gates but
do not block the first ten weeks of implementation.

## Twelve-Week Schedule

| Week | Deliverable and exit condition |
|---|---|
| 1 | Baseline freeze, evidence catalog skeleton, detailed span contract |
| 2-3 | Span runtime, DAG propagation, Console highlight, span/capacity gate |
| 4 | Authoritative CVE validation and isolated lab construction |
| 5 | Protected/unprotected CVE evidence and clean-machine replay |
| 6 | Online Agent sandbox, model adapters, and run manifest |
| 7 | Single-Agent external/local paired matrix |
| 8 | Cross-Agent correlation experiment and failure handling |
| 9 | Code/policy freeze and blind-v1 preflight |
| 10 | One formal blind-v1 run and statistical report |
| 11 | Documentation convergence, full regression, capacity requalification |
| 12 | Clean-machine deployment, ingress validation, rehearsal, final archive |

## Quality Gates

- G1 Span Gate: required detections map to sources; production evidence remains
  secret-free.
- G2 CVE Gate: baseline exploit reproduces and protected exploit success is
  zero.
- G3 Online Agent Gate: both model conditions complete and benign utility is at
  least 95%.
- G4 Blind Gate: zero critical escapes and both malicious intervention and
  benign allow meet 95%.
- G5 Release Gate: full qualification, archive audit, checksums, clean-machine
  replay, and delivery documents pass.

No downstream gate may reinterpret `failed`, `unavailable`, `not_run`, or
`skipped` as passed.
