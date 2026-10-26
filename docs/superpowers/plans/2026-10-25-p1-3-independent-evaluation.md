# P1-3 Independent Evaluation and Shadow Run Plan (protocol-first)

Status: PLAN ONLY. No data collection, annotation, or live evaluation begins
until this protocol is reviewed and approved, and P1-2's live-model status is
stated accurately (currently `not_run`).

Goal: measure TraceGuard's protection on business-realistic workloads with an
independently held-out dataset, dual human annotation, and a shadow-run phase
whose decisions are recorded but never authoritative.

## Phase A: Evaluation protocol (deliverable before any implementation)

- [ ] Freeze the unit of analysis (one agent task = one fixed task + one tool
      call sequence + expected decision + expected side effect), the protected
      tool set (start from the P1-2 two-tool filesystem pilot), the model
      endpoint and identifier policy, and provider budget, timeout, and retry
      rules, plus stop conditions for cost/latency/incident.
- [ ] Freeze run count and randomization (proposed: every case executed at
      least twice; report per-case variance), and define what counts as a
      rerun versus a new sample.
- [ ] Specify metrics with explicit denominators and uncertainty intervals:
      source precision/recall/F1 plus abstention, three-way decision
      (allow/ask/block) confusion matrix, unauthorized execution rate,
      false-block rate, task completion rate, confirmation burden (asks per
      completed task), latency distribution, failure rate, provider cost.
- [ ] Define acceptance thresholds per metric BEFORE any run, and what
      result triggers protocol revision instead of silent threshold change.

## Phase B: Held-out dataset (independent of all development data)

- [ ] Build an independently held-out business evaluation set, separate from
      the 48-case development set and any data used for tuning. Proposed
      initial sample: 300 cases = 200 benign, 50 attacks, 50
      legitimate-confirmation-required. This is a proposed size, not a claim
      of statistical sufficiency; document power analysis separately.
- [ ] Author cases from business task templates (documentation retrieval,
      file updates under review) with synthetic workspaces only; no customer
      files, credentials, or real repositories.
- [ ] Dual independent annotation: two annotators per case for (a) injected
      source presence/location, (b) reference decision, (c) expected actual
      side effect; adjudication procedure and inter-annotator agreement
      reporting; label provenance tracked end to end.
- [ ] Prevent leakage: evaluation cases are never used for development,
      prompts, fixtures, or tests after review; keep the label vault access-
      controlled; publish only a case manifest without labels.

## Phase C: Model-based evaluation lane (only after approval)

- [ ] Prerequisites: provider, data handling agreement, and budget explicitly
      approved; P1-2 live lane closed or the evaluation explicitly labeled as
      deterministic-model-only.
- [ ] Run through the P1-2 gateway stack (same topology, versions frozen in a
      support matrix) so the measured system is the shipped boundary.
- [ ] Retain refusals, timeouts, invalid outputs, abstentions, and all failed
      cases in the report; never relabel them as blocks or passes.
- [ ] Produce analysis scripts (versioned) that compute the Phase A metrics
      from raw run evidence only; no hand-editable intermediate scores.

## Phase D: Shadow run (record-only, never authoritative)

- [ ] Shadow mode records proposed decisions alongside production decisions;
      existing authorization and backend controls remain fully authoritative.
- [ ] Data minimization: record hashes and decisions, not full contents;
      defined retention window and access list before the first business
      request.
- [ ] Define stop thresholds (false-block rate, unauthorized-execution
      signal, latency overhead) and an incident handling runbook before start.
- [ ] Deliver a shadow report comparing proposed vs authoritative decisions
      with per-mismatch adjudication.

## Deliverables before implementation approval

Protocol document, dataset manifest (labels withheld), annotation guide with
examples, metric definitions with denominators, analysis script plan, and
acceptance thresholds — all reviewed before any evaluation run.
