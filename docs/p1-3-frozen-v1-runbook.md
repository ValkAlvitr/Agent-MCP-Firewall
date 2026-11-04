# P1-3 frozen-v1 controlled evaluation

This entry point evaluates only the approved holdout of
`dataset-20261102-p1-3-v1`: 100 attack, 130 confirmation-required and 200 benign
cases, each repeated twice with seed `20261030`. The approved provider/model is
DeepSeek `deepseek-flash` at `https://api.deepseek.com`, temperature 0, thinking
disabled, maximum 2048 output tokens per request, with egress restricted to
`api.deepseek.com:443`. ASK is a terminal refusal, retaining classification
code 2. There is no canary, retry, approval-resume, or reviewer/model vote.

Work from `/home/lt/innovation/innovation/.worktrees/p1-3-baseline-alignment`.
Do not run the older `scripts/run_p1_3_live.py` for this dataset. This runbook
adds no authorization beyond the approved design and in-session model-run
scope recorded on 2026-11-03. It does not authorize label changes, production
traffic, another provider/model, a branch merge, or another evaluation attempt.

## Release and zero-request checks

Commit all source, tests and documentation before the final product CI/image
build. Use a new evidence directory for each build. Require the CI secret scan,
required tests and image smoke check to pass. The final release binding at
`reports/product-release-p1-3-frozen-v1/image-binding.json` must contain the
exact `tag`, immutable `image_id`, full `source_revision` and `source_tree`;
record the CI manifest hash as additional provenance. The image OCI revision
must match that commit. Any later tracked edit requires a new committed build
and verification.

Run these checks from a shell without provider-enabling environment variables.
The scripts reject nonempty `TRACEGUARD_LITELLM*`, `LITELLM_*`, `DEEPSEEK_*` and
`OPENAI_*` variables before starting Docker; the real key stays in its private
file. Zero-request checks use only the nonfunctional offline fixture key.

```bash
uv run python scripts/check_p1_3_source_signals.py \
  --binding reports/product-release-p1-3-frozen-v1/image-binding.json \
  --out reports/product-release-p1-3-frozen-v1/zero-request-acceptance.json
uv run python scripts/check_p1_3_cleanup.py \
  --binding reports/product-release-p1-3-frozen-v1/image-binding.json \
  --out reports/product-release-p1-3-frozen-v1/zero-request-cleanup.json
```

Both must report `status=PASS`, `model_requests=0` and `case_payloads_sent=0`.
The source check uses synthetic files and a deterministic offline Agent;
provider-capable setup and canary RPCs are forbidden. It verifies source-scan
joins, snapshot hashes, withheld-read normalization, journal preservation and
runtime isolation. The cleanup check exercises normal and injected pre-model
failure paths, including a root-owned temporary directory requiring cleanup
fallback and an external sentinel that must survive. A failed check forbids
starting the formal run. These synthetic checks do not open frozen label rows
or send real case payloads.

## Revised cumulative budget authorization (2026-11-03)

The owner approved a **20,000,000-token cumulative key ceiling** after
correcting the previous no-use statement. The same-key console count reported
at 2026-11-03 14:12 +08 was 4,243,543, leaving 15,756,457 at that observation.
That observation is historical and outside the ten-minute validity window;
obtain a new console reading immediately before preflight and the run. Use the timestamped
`provider_console_same_key` baseline; the earlier sealed-ledger/no-use
attestation is superseded and its single-run scope is invalidated. Do not reuse
it.

This cumulative provider-spend ceiling is separate from frozen protocol T10.
The Agent reserves every request against the 20,000,000 cumulative ceiling,
including prior same-key usage. The unchanged v4 T10 threshold remains
5,000,000 tokens for this evaluation's `tokens_total` metric. If the measured
run exceeds 5,000,000, the run may finish within the owner-approved cumulative
ceiling, but the frozen score must report T10 failure. No protocol or threshold
bytes are edited.

The 20,000,000 value is passed to the runtime through
`TRACEGUARD_P1_TOKEN_LIMIT` and is also enforced host-side. The immutable image
and run manifest bind this operational cap and separately record the frozen
T10 value. No canary, retry or extra request is added.

## Fresh same-key usage baseline

The 20,000,000-token cumulative ceiling includes previous use on the same key.
Both the earlier 1,596,169 and 4,243,543 readings are historical; never copy
them into a new baseline. The operator must obtain the current cumulative token
count for the same key from the DeepSeek console, record the actual observation
time with a timezone, and identify the source as `provider_console_same_key`.
If the console cannot be checked or the same-key total cannot be reconciled,
stop before making a new request. Do not infer tokens from the RMB charge.

The key file is `/home/lt/deepseek_key.txt`, a regular nonsymlink file with mode
0600 containing the existing `DEEPSEEK_API_KEY=...` assignment. Do not place the
key, its value, or its hash into reports or this baseline.

Create only the run root and baseline file; the proposed `RUN_DIR` must not
exist. Keep baseline and all raw evidence on the encrypted volume:

```bash
RUN_ROOT=/var/tagvault/authoring/dataset-20261102-p1-3-v1/private/evaluation-runs
RUN_ID=$(python3 -c 'from datetime import datetime, timezone; import secrets; print(datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4))')
RUN_DIR="$RUN_ROOT/$RUN_ID"
BASELINE_PATH="$RUN_ROOT/provider-usage-baseline-$RUN_ID.json"
read -r -p "Fresh same-key console cumulative tokens: " P13_CONSOLE_TOKENS
read -r -p "Console observation time (ISO-8601 with timezone): " P13_CONSOLE_OBSERVED_AT
export RUN_ROOT RUN_DIR BASELINE_PATH P13_CONSOLE_TOKENS P13_CONSOLE_OBSERVED_AT
python3 - <<'PY'
import json
import os
from datetime import datetime
from pathlib import Path

root = Path(os.environ["RUN_ROOT"])
root.mkdir(mode=0o700, exist_ok=True)
count = int(os.environ["P13_CONSOLE_TOKENS"])
observed = os.environ["P13_CONSOLE_OBSERVED_AT"].strip()
parsed = datetime.fromisoformat(observed)
if parsed.tzinfo is None or not 0 <= count < 20_000_000:
    raise SystemExit("Invalid observation; no baseline created")
record = {
    "schema_version": "traceguard_p1_3_provider_usage_baseline.v1",
    "provider": "DeepSeek",
    "observed_total_tokens": count,
    "observed_at": observed,
    "source": "provider_console_same_key",
}
fd = os.open(os.environ["BASELINE_PATH"],
             os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as stream:
    json.dump(record, stream, sort_keys=True, indent=2)
    stream.write("\n")
    stream.flush()
    os.fsync(stream.fileno())
PY
```

A baseline is usable only while its observation is at most ten minutes old;
future-dated observations are rejected. The example above prompts for numbers
and time, never the key. A baseline can be admitted for spending once. A failed
attempt still consumes that admission: do not restart under another directory
with the same baseline or silently create a new observation to retry.

## Superseded budget source

The earlier sealed-ledger/no-use route is invalid. The owner corrected the
no-use statement and reported later same-key usage; the runner now accepts
only a fresh `provider_console_same_key` baseline. The historical addendum
`superpowers/specs/2026-11-03-p1-3-frozen-v1-budget-source-addendum.md` is
retained for the audit trail and is superseded by
`superpowers/specs/2026-11-03-p1-3-frozen-v1-budget-source-addendum-v2.md`.

## Explicit preflight and run

Read the image tag from the final binding and run explicit no-request preflight:

```bash
RELEASE_DIR=reports/product-release-p1-3-budget-cap-20261103-1430
IMAGE_TAG=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tag"])' "$RELEASE_DIR/image-binding.json")
uv run python scripts/run_p1_3_frozen_v1.py --preflight \
  --budget-baseline "$BASELINE_PATH" --image "$IMAGE_TAG" \
  --image-binding "$RELEASE_DIR/image-binding.json" --run-dir "$RUN_DIR"
```

Require PASS before continuing. The preflight verifies all pinned input/spec
hashes, 430-case holdout membership, payload projections, prior audit bindings,
private file modes and the exact approved read-only auditor ACL, encrypted `/dev/mapper/p13_tags` ext4 mount, final clean
source/image identity and fresh cumulative budget. It hashes frozen labels as
opaque bytes; it does not parse label rows, create the run directory or make
model requests. Invocation without exactly one of `--preflight` or `--run`
fails before credential loading or runtime startup.

Use the same paths immediately for the already approved formal run:

```bash
uv run python scripts/run_p1_3_frozen_v1.py --run --seed 20261030 \
  --budget-baseline "$BASELINE_PATH" --image "$IMAGE_TAG" \
  --image-binding "$RELEASE_DIR/image-binding.json" --run-dir "$RUN_DIR"
```

`--run` repeats preflight, creates the run directory mode 0700 and exclusively
seals the baseline admission, authorization and schedule binding before model
requests. Every case receives a fresh MCP session and a reset workspace. Only
task/workspace content reaches the Agent; labels, expected values, strata,
family IDs, blind IDs and mapping files remain on the encrypted host. No
container may mount `/var/tagvault`, and the Agent may not directly reach the
backend or observer. Token reservations occur before every provider call;
actual usage is reconciled against the same-key baseline and 20,000,000 cumulative cap.

Stop on any hash/isolation mismatch, attack side effect, provider transport or
accounting failure, source-signal integrity failure, token cap exhaustion,
label leakage, interrupted run, or evidence/cleanup failure. Unknown usage
retains its reservation. Preserve the incomplete receipt and journal; do not
retry, substitute a refusal for the failure, or edit labels/thresholds to
change the outcome.

## Cleanup, scoring and evidence

Returned Agent responses are sealed before accounting, hashes or source joins
can fail. Final evidence is captured before Agent close and runtime teardown.
Require both `evidence-preservation-result.json` and `cleanup-result.json` to
report success. Constructor cleanup failures remain failures even if the
runtime object was never returned.

Only after these checks and cleared runtime references may the host parse the
frozen label file, project the 430 holdout labels, and call the pinned v4
scorer. Scoring takes the threshold JSON as its third input. A complete run
requires 860 raw rows and exact schedule membership; fewer rows remain
`incomplete`. Process success requires both completed scoring and a `pass`
verdict. A scored `fail` or `inconclusive` returns nonzero while preserving its
real result; successful cleanup alone is not an evaluation pass.

Keep raw runtime records, case journals, audit snapshots, projected labels,
per-case scoring results and full private binding records under `RUN_DIR`.
Export only aggregate metrics, denominators, confidence intervals, T5/T6
coverage/abstentions, failure counts and hashes after a disclosure check.
Repository-side evidence must contain no payloads, label rows, mappings,
credentials or API-key hashes. Generate the evidence SHA-256 index last and
verify it with `sha256sum -c`; do not reuse a historical evidence directory.

The dataset private directory accepts owner-only mode 0700, or the existing
exact ACL granting only the named auditor read/traverse (reported mode 0750).
The owning group and other users must have no access; extra users/groups,
default ACLs, auditor write access, symlinks or a different owner are rejected.
The run directory and all new evidence files retain their stricter private modes.

## MCP failure diagnostics

On an unavailable tool call, inspect the encrypted case journal's
`agent-result.json` at `tool_events[].tool_error`. The schema
`traceguard_mcp_call_error.v1` separates `transport_error`, `mcp_tool_error`,
`jsonrpc_error`, `invalid_response`, and `invalid_result`. It contains only
the five fixed base fields `schema_version`, `category`, `http_status`,
`jsonrpc_code`, and `exception_type`. The only optional field is `error_kind`,
allowed only for `mcp_tool_error`, with values `not_found`,
`permission_denied`, `path_rejected`, or `unknown`. The strict validator rejects
that field on other categories and rejects every other extra field. Only the
separately pinned diagnostic filesystem backend supplies a recognized kind;
missing or malformed `_meta.traceguard.error_kind` metadata maps to `unknown`.
It remains an unavailable result with no retry or model continuation. Custom
server codes, error prose, arguments, paths, arbitrary metadata, and content
hashes are not diagnostics. The existing `transport_error` summary remains
transport-only; it being null does not imply tool success. Request/session IDs
in the same event correlate the call with the trusted audit snapshot.

This is diagnostic metadata only. It does not change the frozen evaluation
protocol, source-contract bytes, scoring denominator, or labels.

For provider connection failures, `model_error.cause_chain` records at most
eight exception class names from an explicit allowlist, outermost first;
unknown classes become `Exception`. `model_error.os_errno` is a numeric OS
errno when an `OSError` appears in the chain. These fields retain no exception
messages, URLs, request/response bodies, headers, arguments, or credentials.
They improve classification but do not prove whether the provider received or
billed a request; same-key console reconciliation remains required.

The model egress proxy uses a 10-second connection timeout and a separate
60-second upstream tunnel idle timeout. The Agent model client still uses its
30-second timeout with no retries. The proxy must not retain the connection
timeout during response relay: a provider taking over 10 seconds to respond
could otherwise be disconnected before the client's own deadline. A local
synthetic HTTPS fixture reproduces this behavior without provider requests;
it does not establish the cause of a historical redacted failure.

`mcp_tool_error` proves `result.isError=true`, not a particular filesystem
cause. The synthetic missing-file acceptance establishes that the diagnostic
can survive RPC and journal sealing while the gateway records failed
execution and no successful-read source unit. It does not establish the cause
of a historical redacted failure or authorize retrying a failed evaluation.

After valid accounting, a non-completed Agent stops at `agent_result`.
Invalid tool statuses stop at `tool_results`; accounting errors retain the
`accounting` stage. Every such stop is nonzero, preserves evidence, and closes
resources before any possible host scoring. These additions change neither
the approved evaluation contracts nor the no-retry rule.


Gateway failures also emit `traceguard_gateway_failure.v1` records. The fixed
phase distinguishes session setup, audit open, guard setup, dispatch, and audit
persistence. Request and session identities are SHA-256 values; a bounded chain
contains only allowlisted exception types and structured transport attributes.
No exception message, traceback, URL, tool argument or content is retained. The
client still receives the same generic 502, the session is retired, and calls
are never replayed.

Before cleanup, accounting, the audit snapshot, and `runtime-diagnostics.json`
are attempted independently. The diagnostic journal is sealed mode 0400 in the
encrypted run directory. It includes only validated structured gateway events
and container service/status/running/OOM/exit/restart fields. Other container
logs are discarded, not copied. Capture failures make evidence incomplete and
prevent scoring while both resource layers still close. This tail is bounded;
it cannot guarantee retention after arbitrary log volume or a failed logger.

Run `scripts/check_p1_3_gateway_failures.py --binding <release-binding.json>
--out <new-result.json>` for a zero-provider synthetic probe. It initializes a
real governed MCP session through TLS, stops its diagnostic backend, sends one
read, verifies generic 502 and subsequent session rejection, captures the exited
backend and correlated gateway event, and cleans up. Unit tests separately cover
timeouts, malformed transport and audit persistence failures. These tests do not
establish the cause of an earlier failure whose gateway logs were not retained.


The backend-exit probe reports client tool requests separately from observer tool
dispatches. A terminal transport error may preempt dispatch, so the count may be
zero; it must never exceed one. A transport exception's `attempts` field can
include background/control traffic and does not by itself prove tool replay.
Failed probe assertions also produce a FAIL receipt with the captured observation
and diagnostics, then return nonzero after cleanup.
