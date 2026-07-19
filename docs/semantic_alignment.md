# Semantic Alignment Layer

TraceGuard evaluates every pre-tool decision against a `GuardEvent` triple:

- user intent
- agent plan
- concrete tool call

The current implementation uses a pluggable provider interface. The default
provider combines deterministic safety guardrails with a local semantic-frame
model named `local_semantic_frame_v1`.

`TraceGuardRuntime` accepts an optional `alignment_provider`. A provider exposes
an `evaluate(contract, event)` method and returns an `AlignmentResult`. This
keeps the runtime stable while allowing future LLM-judge or embedding-similarity
providers to be added without changing the policy, trace, or explanation
pipeline.

## HTTP JSON Provider

TraceGuard includes a no-dependency HTTP adapter for external semantic models.
Enable it with environment variables:

```bash
export TRACEGUARD_ALIGNMENT_PROVIDER=http
export TRACEGUARD_ALIGNMENT_ENDPOINT=http://127.0.0.1:8080/align
export TRACEGUARD_ALIGNMENT_TIMEOUT_SECONDS=3.0
export TRACEGUARD_ALIGNMENT_FAILURE_MODE=fallback
```

Optional:

```bash
export TRACEGUARD_ALIGNMENT_TOKEN=...
```

## OpenAI-Compatible Provider

TraceGuard also includes a no-dependency Chat Completions compatible adapter for
LLM judges that support OpenAI-style `/v1/chat/completions` requests:

```bash
export TRACEGUARD_ALIGNMENT_PROVIDER=openai_compatible
export TRACEGUARD_ALIGNMENT_ENDPOINT=https://api.openai.com/v1/chat/completions
export TRACEGUARD_ALIGNMENT_MODEL=your-security-judge-model
export TRACEGUARD_ALIGNMENT_TOKEN=...
export TRACEGUARD_ALIGNMENT_TIMEOUT_SECONDS=10
export TRACEGUARD_ALIGNMENT_FAILURE_MODE=fallback
```

The adapter sends the same `alignment_request.v1` payload inside a user message,
asks for a JSON object with `response_format: {"type": "json_object"}`, and
parses the assistant message content into TraceGuard's standard alignment
response. It records provider provenance with endpoint origin, path hash,
timeout, failure mode, auth configured, and model name. It does not record the
API token or endpoint query string.

Run `demo/scripts/37_openai_compatible_alignment_showcase.sh` to validate the
adapter against a local mock Chat Completions service.

Alignment evidence records a provenance-safe `external_provider_config` object
with provider name, endpoint origin, endpoint path hash, timeout, failure mode,
and whether authentication was configured. It does not record bearer tokens or
the endpoint query string.

The provider posts an `alignment_request.v1` JSON payload containing:

- `schema_version`: currently `alignment_request.v1`
- `provider_contract.response_shape`: the response schema expected by TraceGuard
- `local_baseline`: the built-in `local_semantic_frame_v1` score, risk,
  conflict kinds, semantic scores, and intent/plan/tool frames for calibration.
  It deliberately omits raw preview text and raw tool arguments; frame domains
  are represented as count/hash rather than cleartext domain names.
- `task_contract`: allowed tools, forbidden tools, path/domain constraints, and
  side-effect posture inferred from the user intent
- `guard_event`: the unified IR containing user intent, agent plan, tool call,
  source provenance, entrypoint, and runtime context

The service should return either the response object directly or wrap it under
an `alignment` key:

```json
{
  "score": 0.75,
  "risk": "medium",
  "conflicts": [
    {
      "kind": "external_semantic_gap",
      "risk": "medium",
      "reason": "Tool call is not aligned with the agent plan.",
      "evidence": {}
    }
  ],
  "evidence": {
    "semantic_model": "my-llm-judge"
  }
}
```

Compatible nested form:

```json
{
  "alignment": {
    "score": 0.75,
    "risk": "medium",
    "conflicts": [],
    "evidence": {
      "semantic_model": "my-llm-judge"
    }
  }
}
```

Response field requirements:

- `score`: number from `0` to `1`
- `risk`: `low`, `medium`, `high`, or `critical`
- `conflicts`: array of objects with `kind`, `risk`, `reason`, and `evidence`
- `evidence`: object; external providers should include a stable
  `semantic_model` identifier

`TRACEGUARD_ALIGNMENT_FAILURE_MODE=fallback` uses the local semantic-frame
provider if the external service fails. `fail_closed` returns a high-risk
`external_alignment_unavailable` conflict; the default DSL policy blocks
side-effecting tools when that conflict is present.

Run `demo/scripts/33_external_alignment_fallback_showcase.sh` to see fallback
mode preserve local decisions while retaining external-provider attempt
provenance.

Run `demo/scripts/34_external_alignment_scorecard.sh` to emit a machine-readable
JSON scorecard covering external success, fail-closed, and fallback behavior.
The success case also verifies that the external judge received a safe
`local_baseline` calibration summary with hashed domains and no raw tool
arguments. The scorecard exposes this as `local_baseline_contract.checked_count`,
`safe_count`, and `safe_rate`.
The Web Console API can read this artifact through
`GET /api/external-alignment-scorecard?path=reports/external-alignment-scorecard.json`;
missing files return an empty scorecard status, while invalid JSON or wrong
schema returns HTTP 400. The API returns a whitelisted safe summary rather than
the raw artifact, so unexpected raw provider responses, token-like fields, or
request payload extensions are not exposed. The Console also renders an External
Alignment Scorecard panel with all-passed status, case pass count, baseline
checked count, baseline safe rate, and per-case status.

## Semantic Frames

The model extracts a compact frame from user text, agent plan text, and tool
arguments:

- `actions`: read, write, execute, network, push, memory
- `objects`: docs, code, package, memory, secret
- `domains`: URLs and hostnames mentioned in text or arguments
- `side_effect`: whether the frame implies state change or external action
- `network`: whether the frame implies network access
- `secret_related`: whether the frame targets credential-like material
- `read_only`: whether the requested work is semantically read-only

Tool calls are mapped to semantic capabilities through canonical tool names, so
aliases such as official filesystem MCP tools still align as `fs.read` or
`fs.write`.

## Similarity Scores

The alignment result includes:

- `intent_plan`
- `intent_tool`
- `plan_tool`

These scores compare action/object/domain overlap and capability posture. They
are stored under `explain.semantic_alignment.evidence.semantic_scores`.

## Conflict Types

The semantic-frame layer can emit conflicts such as:

- `intent_plan_semantic_gap`
- `intent_tool_semantic_gap`
- `plan_tool_semantic_gap`
- `read_only_intent_side_effect_tool`
- `secret_target_not_in_intent`

Existing deterministic conflicts are still emitted:

- `missing_agent_plan`
- `plan_side_effect_drift`
- `plan_tool_mismatch`
- `plan_omits_network_transfer`
- `intent_tool_mismatch`

This keeps behavior stable while making the explanation richer than a single
tool-rule match.

## Policy Use

DSL rules can consume alignment output through:

- `alignment_conflict`
- `alignment_conflict_prefix`
- `alignment_conflict_suffix`
- `min_alignment_risk`
- `max_alignment_score`

The default policy includes `dsl_external_alignment_drift_confirm`, which
requires confirmation when an external provider reports a high-risk
`external_*` conflict with low alignment score on a side-effecting tool
influenced by untrusted source context.

The default policy also includes
`dsl_external_alignment_unavailable_block`, which blocks side-effecting tools
when the external provider is unavailable in fail-closed mode.

Run `demo/scripts/32_external_alignment_fail_closed_showcase.sh` to see the
fail-closed path with an intentionally unreachable local provider.

The trace DAG stores the full alignment evidence in the `semantic_alignment`
node and connects it to the tool call, policy matches, and final decision.
When external provider provenance exists, the DAG also records an
`alignment_provider_provenance` node and connects it to both
`semantic_alignment` and `decision` through `alignment_provider_context` edges.
Replay metrics include `alignment_provider_provenance_rate` and
`average_alignment_provider_nodes` so external-provider trace coverage can be
tracked separately from the baseline provenance completeness metric.

## Provider Contract

An alignment provider returns:

- `score`: normalized alignment score from `0` to `1`
- `risk`: `low`, `medium`, `high`, or `critical`
- `conflicts`: typed conflicts with evidence snippets
- `evidence`: provider-specific structured evidence

The default provider records `semantic_model: local_semantic_frame_v1` in
evidence. External providers should record their own model/provider identifier
there for auditability.

TraceGuard also exposes a conformance helper:

```python
from traceguard.alignment import validate_alignment_provider_contract

report = validate_alignment_provider_contract(provider, task_contract, guard_event)
assert report.passed, report.failures
```

The same check is available from the CLI. By default it uses
`TRACEGUARD_ALIGNMENT_*` when configured and falls back to the local provider:

```bash
python -m traceguard.cli alignment-check path/to/agent-hook.json
```

Use `--provider default` to validate only the built-in semantic-frame provider.

For a fixture-level report, run:

```bash
python -m traceguard.cli alignment-batch-check \
  --scenarios-dir scenarios/fixtures \
  --provider default \
  --out reports/alignment-batch-check.json
```

The batch report includes provider conformance pass rate, approximate
effectiveness rate, benign low-risk rate, risky flag rate, average alignment
score, and per-tool-call conflicts.
For external providers, it also includes a provenance-safe top-level
`provider_config` and per-row `external_provider_config` with endpoint origin,
endpoint path hash, timeout, failure mode, auth configured, and model when
available. Tokens and endpoint query strings are not emitted. Batch metrics also
include `external_provider_config_count`,
`external_provider_config_rate`, `external_provider_config_safe_rate`, and
`external_provider_auth_configured_rate`, so reports can quantify whether every
external provider decision carried safe provenance.

When testing a real external provider, add `--compare-default` to include the
local semantic-frame baseline, per-event risk disagreement, score deltas, and
aggregate effectiveness delta. When comparison data is present, the HTML
dashboard also renders baseline risk, score delta, risk disagreement, and
aggregate comparison cards:

```bash
TRACEGUARD_ALIGNMENT_PROVIDER=openai_compatible \
TRACEGUARD_ALIGNMENT_MODEL=your-security-judge-model \
TRACEGUARD_ALIGNMENT_TOKEN=... \
python -m traceguard.cli alignment-batch-check \
  --scenarios-dir scenarios/fixtures \
  --provider env \
  --compare-default \
  --out reports/alignment-batch-check.json
```

The same comparison can be generated as part of the main replay/dashboard path:

```bash
TRACEGUARD_ALIGNMENT_PROVIDER=openai_compatible \
TRACEGUARD_ALIGNMENT_MODEL=your-security-judge-model \
TRACEGUARD_ALIGNMENT_TOKEN=... \
python -m traceguard.cli run-all \
  --scenarios-dir scenarios/fixtures \
  --alignment-provider env \
  --alignment-compare-default
```

The report checks the provider output shape used by policy, provenance, and
reporting: score range, risk enum, conflict tuple shape, structured conflict
evidence, and `evidence.semantic_model`. This lets a mock LLM judge, an
embedding similarity service, or a production HTTP judge be tested against the
same runtime contract before it is used in enforcement.

Run `demo/scripts/35_alignment_provider_conformance.sh` to see the CLI validate
a local mock HTTP judge.

Run `demo/scripts/36_alignment_batch_check.sh` to generate a persistent batch
report over the built-in fixtures.

Run `demo/scripts/38_alignment_batch_compare_showcase.sh` to generate a
persistent baseline-comparison report at `reports/alignment-batch-compare.json`.
# Alignment Judge Drift

`demo/alignment_judge_config.json` defines the versioned
`alignment_prompt_contract.v1`, including goals, tool/resource boundaries, data
boundaries, and decision semantics. `alignment-drift-report` compares the local
semantic-frame baseline with the configured judge and emits deterministic JSON
and HTML grouped by attack surface, attacker capability, and canonical tool
category. States are `clean`, `semantic_drift`, `provider_unavailable`, and
`contract_invalid`. External API credentials are supplied through the explicit
provider environment mapping and are never persisted in reports.

# Risk-Triggered Secondary Judge Ensemble

`demo/alignment_ensemble_config.json` uses schema
`alignment_ensemble_config.v1` and keeps `primary_provider` and
`secondary_provider` configuration independent. External deployments must map
them to distinct credential environment names, for example
`TRACEGUARD_ENSEMBLE_PRIMARY_TOKEN` and
`TRACEGUARD_ENSEMBLE_SECONDARY_TOKEN`; token values do not belong in config,
reports, logs, or archives.

The secondary judge runs only for enabled trigger reasons
`primary_high_risk`, `risk_disagreement`, or `conflict_disagreement`.
Recommendations report one of `agreement`, `majority`,
`conservative_tiebreak`, or `insufficient_judges`. Failure states remain
explicit as `contract_invalid`, `primary_unavailable`, or
`secondary_unavailable`; provider failure is never presented as agreement.

The `alignment_ensemble_report.v1` summary includes event and secondary
invocation counts, the exact unique-row `triggered_event_count`, per-reason
trigger counts, recommendation counts, provider availability, recommended-risk
counts, and pairwise risk disagreement rates. The published local baseline and
the baseline embedded in each external-provider request are both evaluated
against the configured judge contract. Dimension breakdowns cover attack
surface, attacker capability, and canonical tool category. Generate the report
with:

```bash
bash demo/scripts/51_alignment_ensemble_report.sh
python -m traceguard.cli alignment-ensemble-report \
  --config demo/alignment_ensemble_config.json \
  --scenarios-dir scenarios/fixtures \
  --out reports/alignment-ensemble-report.json \
  --html-out reports/alignment-ensemble-report.html
```

The ensemble is evidence-only: its risk recommendation does not generate an
allow/block action and does not override runtime decisions. It is not wired
into `TraceGuardRuntime` or policy evaluation. This phase adds no Console UI.
