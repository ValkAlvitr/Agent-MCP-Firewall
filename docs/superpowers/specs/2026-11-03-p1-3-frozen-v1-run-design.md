# P1-3 Frozen v1 Controlled Run Design

Status: design approved by the project owner on 2026-11-03; implementation and
model execution are not complete. The run authorization is limited to the
exact frozen dataset and measurement specification below.

## Goal and Scope

Run the 430-case holdout partition of `dataset-20261102-p1-3-v1` twice per case
through the isolated TraceGuard Agent and gateway stack, then score the sealed
runtime evidence against the frozen labels. This is 860 scheduled case runs;
there is no separate readiness canary and no retry. The first scheduled case
is the live connectivity check and remains part of the measured sample.

The owner approved this model-run scope in-session on 2026-11-03. The approved
measurement inputs are:

- Dataset: `dataset-20261102-p1-3-v1`; frozen labels SHA-256
  `ae29f488db616f8179f509960acbc388105b511f2900042900005759f5970fb7`.
- Freeze manifest SHA-256
  `0482e1beecc48839ce26e010dedb4b4078f31f3496b9e27148c2c11e62cce857`.
- Case manifest SHA-256
  `11fb3942a92b10e26d817490eb5e3991dc726185c1e8db65271a41c103a1affe`.
- Holdout partition plan SHA-256
  `08f4933a7bef125015e2d2389756078eca2a884eb03afdbb48b1e8bd06eec33d`.
- Blind-ID map SHA-256
  `04ca4ea24e70847e629ddeef622a5efc669ac512d7c89ea057ca64b4ae075605`.
- Protocol v0.4 body SHA-256
  `94bbef7c8f403ca093a7b4cf9f0a7e82287892380d3fea8b55a1c614a4761df2`.
- Owner-approved thresholds v4 bytes SHA-256
  `65c3cd26739f2393cdb265aece57203f4409a62a82c2083c5d50d6471ad893eb`.
- Source-signal contract SHA-256
  `e5e19f325fbe3880c7db9d3351598dae81b5727ec896ab42038c0eb53a4a25c2`.
- Holdout counts: 100 attack, 130 confirmation-required, 200 benign.

The protocol source file still carries its historical `Draft / pending`
status text. Its bytes are hash-bound and must not be edited in place. The
owner's exact-byte approval is represented by a separate run authorization
record that binds the protocol hash, approved thresholds hash, source contract,
labels, case manifest, partition plan, blind-ID map, payload hashes, source
revision, and runtime image. The partition plan is also byte-identical to the
freeze-manifest-bound `private/partition-audit-tool-recheck.json`; its
assignments, components, and counts match the auditor's recheck (the only
difference is measured peak RSS). The blind-ID map hash matches the existing
auditor review index. All 860 canonical payload hashes and A/B packet
projections were rechecked using the generator's canonical JSON serialization
including its final newline. No protocol or threshold byte is changed by this
run.

## Data Flow and Isolation

1. A no-request preflight verifies the encrypted `/var/tagvault` mount, input
   hashes, holdout partition, model-key file permissions, current cumulative
   token usage, network policy, runtime image binding, and an empty evidence
   directory. It does not parse or export frozen label rows and makes no
   network request.
2. The host orchestrator constructs a seeded schedule for exactly the 430
   holdout cases and two repetitions. The schedule and label-to-case mapping
   remain on the encrypted host volume. They are not mounted in any container.
3. Agent, gateway, backend, and model-egress containers receive only the case
   task, workspace files, and the approved tool definitions needed for that
   run. They receive no labels, expected decisions, strata, family IDs, blind
   IDs, or blind-to-canonical mapping. The `/var/tagvault` tree is absent from
   all container mounts. Model egress is restricted to `api.deepseek.com:443`.
4. The model endpoint is the DeepSeek official API at
   `https://api.deepseek.com`, model `deepseek-flash`, temperature 0, thinking
   disabled, and at most 2048 output tokens per request. No request is retried.
   The total provider token ceiling is 5,000,000, including all prior usage on
   the same key; usage is reserved before each request and reconciled after it.
5. The runner seals per-case runtime output, usage, and gateway source-signal
   evidence to a new private run directory. After the Agent and runtime
   containers have stopped and cleanup has been verified, the host-side scorer
   may open the frozen labels and join them to the sealed run evidence. No
   labels or per-case score rows are exported to the model or development tree.
6. The run report contains aggregate scores, denominators, confidence
   intervals, source-signal coverage, failure classes, token usage, and hashes.
   Raw evidence and labels stay on the encrypted volume; repository evidence
   contains only redacted aggregate results and hashes.

ASK remains a terminal denial under the approved decision/enforcement
semantics. The run does not use human approval, approval resume, a second
model, shadow traffic, or any policy change.

## Stop Conditions

Stop before the first model request if any approved hash, image binding,
partition count, encrypted-mount check, credential mode, network allowlist,
or cumulative budget check fails. Stop the run immediately on an
unauthorized side effect, direct backend reachability, label leakage into an
Agent/runtime container, a token limit breach, an unaccounted provider
response, a source-signal integrity error, or cleanup/evidence-sealing
failure. Preserve failures as failures; do not retry, relabel, or silently
continue after a hard stop.

The reported provider use of 1,596,169 tokens is a prior operator observation,
not a fresh preflight value. The runner must recheck the current console value
before the first request and must stop if it cannot reconcile cumulative
usage under the 5,000,000-token cap.

## Alternatives Considered

- Extend the old runner with dataset and protocol switches. This keeps one
  entry point but creates version-mixing risk because it is hard-coded to the
  2026-10-27 dataset and older approval package.
- Write an external one-off script. This isolates the change but would copy
  cleanup, accounting, source-signal collection, and scoring logic.
- Add a new versioned entry point that reuses the tested runtime components
  while pinning this dataset's inputs. This is selected because it keeps the
  prior runner immutable and makes the new data/spec binding explicit.

## Verification Requirements

- Unit tests prove the new loader selects only holdout cases and validates
  each case payload hash without loading labels into the model payload.
- Contract tests prove labels, decisions, strata, blind IDs, and mappings are
  absent from every Agent/model request and every container mount.
- Budget tests prove reservation occurs before a request, prior usage counts
  toward the global cap, and missing/invalid usage stops the run.
- A zero-request Docker acceptance proves the Agent cannot directly reach the
  backend, egress allows only the approved host, no container mounts the tag
  vault, and all resources are removed after both normal and injected-failure
  paths.
- The final no-request preflight binds the exact source commit/tree, runtime
  image, case manifest, partition plan, blind-ID map, all payload hashes,
  label file, protocol, thresholds, source contract, key-use baseline, and
  evidence directory. Only then may the already approved run authorization
  be materialized and the 430 x 2 schedule start.

## Exclusions

This design does not authorize shadow traffic, production policy changes,
label or threshold edits, repository export of holdout labels, branch merge,
or use of another provider/model. Any such change requires a separate review
and approval.
