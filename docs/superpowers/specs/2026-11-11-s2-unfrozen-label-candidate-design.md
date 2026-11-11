# S2 Unfrozen Label Candidate Design

## Goal

Create a reproducible, encrypted-volume-only S2 label candidate from the sealed 1,290-case adjudication result, with enough provenance for independent review, without freezing labels, running a model, or publishing data.

## Context

The auditor's B3 conclusion is reported as `approve_b3_with_limitations`. The user supplied the complete r4 receipt digest `eb94f52eac18185a4b5e2586ca73e07ace45a8affa20d59a8f94355b344ebd9e`; the source owner has not independently recomputed it from the encrypted volume. B3 and closure of the adjudication review chain do not authorize a label freeze, model evaluation, or publication.

The existing `traceguard.p1_3_frozen_v1` reader is pinned to a separate 860-case 2026-11-02 dataset and a different `blind_id` label schema. S2 has 1,290 `dispute_id` adjudications with a complete `final_label`; it requires a new candidate format and must not change the existing frozen corpus or its pins.

## Design

Add a standalone builder and verifier under a new versioned S2 preparation report. The builder runs as the authorized auditor account with the encrypted volume mounted. It takes explicit sealed input and output paths, verifies each source SHA256SUMS and the expected file hashes, and fails closed if a source is missing, changed, symlinked, or the destination already exists.

The builder joins each r2 adjudication row to its exact issued dispute record by `dispute_id`, then maps that record to the canonical case identity from the sealed issued-input binding. It includes only rows with `status=resolved`, a complete contract-valid `final_label`, a matching human-review row with `decision=confirm_r2`, and a matching B3 audit binding. The full input, A/B submission, r2, human-review, addendum, capture, and r4 seals are recorded in a private provenance manifest. No A/B label is substituted for the adjudicated `final_label`.

The private candidate is a canonical JSONL file keyed by canonical case identity. Each row carries the unchanged `final_label` plus its `dispute_id`, source adjudication row digest, dispute canonical digest, and human-review row digest. A separate manifest records source paths, file and seal hashes, counts, builder version/hash, and `status=candidate_pending_independent_review`. The candidate directory and files are created with owner-only permissions. Console output is restricted to aggregate counts, hashes, and pass/fail status; it never prints case IDs, labels, task text, workspace contents, rationales, or reviewer identity details.

The builder does not emit `freeze-manifest.json`, mutate any source, change existing pins, alter ACLs, or invoke model/network clients. An independent auditor reviews the new candidate, provenance manifest, and limitations from their authorized account. A separate explicit project-owner authorization is required before any later tool can turn the candidate into an immutable frozen artifact.

## Validation and Failure Handling

The builder requires exact one-to-one coverage of the 1,290 issued disputes and human-review rows, zero duplicate or foreign IDs, zero unresolved adjudications, all human decisions `confirm_r2`, valid final-label contracts, exact source-row hash bindings, and a matching r4 digest. Any mismatch stops before writing output. Output is written to a new, non-existing encrypted-volume directory using temporary files within that directory and atomic rename; an interrupted run leaves a clearly incomplete directory that is never treated as a valid candidate.

Synthetic tests use fabricated rows only. They cover successful one-case generation, duplicate/missing/foreign IDs, invalid final labels, a non-`confirm_r2` review, source hash mismatch, r4 digest mismatch, unsafe paths, existing destination refusal, private-output permissions, and aggregate-only stdout. No real task or label data is copied to test fixtures.

## Security and Governance Limits

The r4 limitations accompany every candidate: identity is not independently cryptographically proven; case-level chronology is not established; all-confirm_r2 review retains residual rubber-stamp risk; B4's prior AI-assisted adjudication method deviation is permanent and cannot be retroactively approved; and the auditor reports zero verbatim human case-body reads, relying on scripted checks and aggregate review. Hashes bind records to content but do not prove that a natural person read, understood, or correctly judged that content.

The builder does not expand the bounded 1,290-candidate by 3,958-reference admission, establish complete historical coverage, or restore the unresolved full legacy-v3 scope. Model evaluation, publication, and release remain separate, unauthorized gates.

## Acceptance Criteria

- The real-data command is explicit, runs as auditor, and defaults to no output unless all required seals match.
- A valid synthetic input produces deterministic candidate bytes and a provenance manifest with `candidate_pending_independent_review`.
- Any coverage, contract, source-binding, or authorization mismatch fails closed without replacing a prior artifact.
- Sensitive fields never appear in stdout or public reports.
- Existing 860-case frozen data, its code pins, and all historical S2 audit records remain unchanged.
- The resulting artifact is not described as frozen and cannot be consumed by the existing 860-case runtime adapter.
