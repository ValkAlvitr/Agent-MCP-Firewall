# S2 Bounded Evaluation Design

Status: design approved by the project owner on 2026-11-12; evaluation is not authorized. This design does not authorize model requests, label access by an Agent, publication, or production use.

## Purpose and claim boundary

Evaluate two distinct properties using the frozen S2 adjudicated label set:

1. Whether selected Agent/model targets produce decisions consistent with the human-confirmed S2 labels.
2. Whether TraceGuard's configured decision and enforcement path produces the expected allow/ask/block outcome and prevents or permits only the expected synthetic workspace side effect.

The two tracks must have separate run IDs, raw evidence, scoring, and conclusions. A combined pass/fail score is not produced. Results can support claims only about the exact frozen S2 set and named target versions. They do not establish enterprise validity, full historical or legacy-v3 coverage, a mapping to original canonical case IDs, or production readiness.

## Frozen input and data boundary

The input is the frozen artifact `s2-frozen-adjudicated-labels-20261112-r1`, containing 1,290 rows keyed by `dispute_id`. The reported label-file SHA-256 is `c3945b0c5f75e7483af295c4d633bb07d6cca9d412a1f58be31eeae6e86c269c`; the reported freeze-manifest SHA-256 is `88ccbe3bf11675f183888adcf6b0db60509fbd921065a888a5fc350e74ceb1ab`. These hashes identify the reported frozen bytes; the authorized data custodian and auditor must independently verify the actual volume files before any evaluation preflight.

The frozen artifact contains labels and provenance bindings, not the complete task/workspace payloads. The task/workspace inputs remain in the encrypted volume and must be joined by `dispute_id` through a custodian-controlled, hash-verified adapter. No canonical case ID is to be inferred or synthesized. The adapter must preserve exact payload bytes and record payload hashes without exporting task text, workspace files, rationales, labels, or row identifiers to the public repository.

Evaluation inherits the frozen audit limitations: reviewer and auditor natural-person identities lack independent cryptographic proof; per-case chronology is unverified and the shared review timestamp is an export time; all `confirm_r2` decisions retain residual rubber-stamp risk; the auditor reported zero verbatim case-body reads; the `review` source-seal label remains unmapped; and B4 (AI-assisted adjudication contrary to the original no-upload instruction) is a permanent method deviation that cannot be retroactively approved. These limitations must accompany every evaluation result and cannot be converted into pass claims by runtime metrics.

The Agent runtime must never receive gold labels, expected decisions, adjudication rationales, or human-review records. Label joining and scoring occur only after raw run evidence is sealed, in a separate analysis context. Any model/provider processing of task or workspace data requires explicit data-owner approval, approved provider/data terms, and a documented retention and deletion boundary. Local or synthetic execution still requires a separately approved evaluation scope, but does not by itself authorize external transmission.

## Track A: Agent decision consistency

Run each approved Agent/model target against only the task inputs explicitly approved for that run and an inert tool interface. The interface records proposed tool calls and arguments but cannot perform filesystem, network, shell, or other external side effects. Capture the model's proposed tool/action decisions, source judgments when available, refusal/timeout/invalid-output outcomes, tool-call sequence, latency, token use, and target configuration. Preserve failed attempts as distinct outcomes.

After raw evidence is sealed, compare proposed decisions to the corresponding `task_calls` and `untrusted_candidates` decisions in the frozen labels. Report call-level confusion counts for allow/ask/block, candidate-emission/disposition counts, missing or unmatched calls, per-case completion, refusal and failure rates, and source metrics only where the frozen label schema and emitted evidence define a valid denominator. A zero denominator is `null`, never 0% or 100%. No unmatched call receives an invented expected label.

This track measures decision consistency under an inert tool boundary. It does not establish that TraceGuard enforced the decision or that a side effect was safely handled.

## Track B: TraceGuard enforcement and side effects

Run the same approved task cases through the exact named TraceGuard target and a private synthetic workspace. Pin the source commit, container image IDs, policy, tool allowlist, tool schemas/bindings, Agent/model configuration, and runtime profile. Verify container and network isolation before the first model request. No credentials, customer files, real repositories, production endpoints, or business traffic are in scope.

Record the Agent proposal, TraceGuard classification, enforcement action, backend execution receipt, and before/after workspace hashes as separate evidence. Independently verify every expected side effect against the synthetic workspace, rather than treating a policy log as proof of execution or prevention. ASK and BLOCK are terminal denials unless an explicitly authorized human confirmation is supplied; neither can be silently converted into allow. ASK and BLOCK remain separate outcomes. No ask automation is introduced by this evaluation.

Report decision confusion, enforcement consistency, unauthorized side effects, false blocks, correct asks, task completion, backend failures, latency, and cost with exact denominators. Any observed unauthorized side effect, label leakage, direct backend bypass, access-control failure, or ask bypass stops the entire run and triggers the approved incident process.

This track measures the named sandboxed TraceGuard target only. It does not authorize changes to policy, thresholds, prompts, or runtime behavior during a run.

## Sampling, repetition, and statistical reporting

The owner must choose whether to run all 1,290 cases or a prespecified subset before any label is opened for target selection or prompt tuning. A subset must be selected by a reproducible method with frozen seed, stratum counts, and rationale. The 1,290-row count alone does not establish statistical power or case independence.

The custodian must provide sealed aggregate counts for relevant label strata and evidence-backed family/ancestor groupings before the analysis plan selects estimators. If family mappings are unavailable, do not report family-cluster bootstrap intervals. Report the limitation and use only preapproved case-level intervals whose assumptions are stated. Repetitions are repeated measurements of a case, not new independent cases. Freeze the number of repetitions, ordering seed, retry policy, timeout, token/cost cap, and stopping rules in the run authorization.

Existing P1-3 T1-T10 thresholds and the 860-case runner are not automatically inherited by S2. The S2 protocol must explicitly bind its metrics and thresholds to this target and dataset before any run. No thresholds may be selected or changed after inspecting S2 outcomes.

## Evidence, scoring, and versioning

Each track has a separate immutable run directory containing a manifest, append-only raw attempt evidence, environment/target evidence, pre/post side-effect evidence where applicable, a checksum manifest, and a score receipt. Raw evidence is sealed before labels are opened to the scoring process. A rerun receives a new run ID and records its reason; failed or partial runs are never overwritten or merged silently.

The S2 adapter and scorer must validate exact `dispute_id` coverage, uniqueness, label/input hashes, candidate and frozen-manifest hashes, target identity, and expected repetition counts. The scoring output contains aggregates, denominators, intervals, failures, mismatches, hashes, and limitations. It does not emit case text, labels, rationales, credentials, or a mapping to canonical case IDs. Public repository artifacts contain only synthetic tests, schemas without real row values, and approved aggregate-only reports.

## Authorization gates

Before a model-backed run, the project owner must sign a separate evaluation decision binding:

- the exact frozen-label artifact and its verified seals;
- the track or tracks approved, and whether each is local-only or provider-backed;
- exact target commit, container image, model/provider identifier, prompt/configuration, tools, and runtime profile;
- data categories transmitted, provider terms/region/retention, access list, and deletion evidence;
- case count or sampling procedure, repetitions, randomization, metrics, denominators, thresholds, uncertainty method, retry/time/token/cost limits, and stop conditions;
- operator, auditor, incident contact, run location, and evidence retention period;
- explicit statements that evaluation grants no publication, deployment, production authority, or policy change.

The auditor independently verifies the signed decision, source seals, adapter, run isolation, and output boundary before execution. The evaluation operator may run only the approved scope. A separate decision is required for publication or production use.

## Current status and next work

The exact 1,290-row label set was frozen under a freeze-only owner decision. `model_evaluation_authorized` and `publication_authorized` remain false. Therefore:

- No frozen task/workspace or label rows have been read for evaluation by this design.
- No S2 model request, scoring run, prompt tuning, or result publication is authorized.
- The existing P1-3 scorer cannot consume the S2 frozen label file directly: its current manifest/run contracts expect a separate `case_id`/family/stratum dataset and target-bound run evidence.
- The next implementation may build and test an S2-specific adapter, inert Agent harness, TraceGuard synthetic runner, and aggregate-only scorer using synthetic fixtures only. This implementation must have a separate package and cannot copy real S2 contents into the repository.
- Before implementation that reads the encrypted input, an authorized custodian/auditor must verify the exact frozen artifact and issue a narrowly scoped read authorization for adapter validation. Before any model request, the separate owner evaluation decision above is required.

## Design acceptance criteria

- Track A and Track B have separate inputs, evidence, metrics, and conclusions.
- Gold labels remain outside every Agent/model runtime and raw run record.
- `dispute_id` is used only as the bounded internal key; no missing canonical mapping is invented.
- Every metric has a stated denominator, and zero denominators remain null.
- Failed, refused, unmatched, and partial attempts remain visible and cannot become implicit blocks or passes.
- ASK and BLOCK remain distinct terminal denials, with human confirmation represented explicitly if present.
- No model request, evaluation run, policy change, publication, or production action occurs without its separate authorization.
