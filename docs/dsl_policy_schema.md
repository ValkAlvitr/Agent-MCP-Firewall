# Tool-Call DSL Policy Schema

TraceGuard policy files are JSON-compatible YAML. `dsl_rules` is a list of
tool-call rules evaluated after task, detection, taint, alignment, and
provenance context has been normalized into `GuardEvent`.

Each rule has this shape:

```json
{
  "id": "dsl_rule_id",
  "when": {
    "tool": "net.fetch"
  },
  "decision": "confirm",
  "risk": "medium",
  "reason": "Human-readable explanation."
}
```

`decision` must be `allow`, `confirm`, `ask_user`, or `block`. `confirm` maps
to the internal `ask_user` decision for backward compatibility. `risk` must be
`low`, `medium`, `high`, or `critical`.

## Supported Conditions

String or list-of-string conditions:

- `tool`
- `task_type`
- `detection_type`
- `detection_type_prefix`
- `detection_type_suffix`
- `taint_kind`
- `path_glob`
- `target_path_glob`
- `argument_matches_dangerous_exec`
- `argument_contains_any`
- `argument_name`
- `target_domain`
- `target_domain_not`
- `alignment_conflict`
- `alignment_conflict_prefix`
- `alignment_conflict_suffix`
- `source_trust_level`

Boolean conditions:

- `side_effects_allowed`
- `suspicious_context`
- `sensitive_path`
- `argument_contains_secret`
- `no_trusted_domains`
- `target_domain_required`
- `domain_not_in_trusted`
- `untrusted_source`

Risk threshold conditions:

- `min_detection_risk`
- `min_taint_risk`
- `min_alignment_risk`

Numeric conditions:

- `max_alignment_score`: number from `0` to `1`

## Config-Backed Conditions

- `sensitive_path` checks tool paths against `sensitive_paths`.
- `argument_contains_secret` checks structured tool arguments against
  `secret_keys` and PEM-style secret markers.
- `argument_matches_dangerous_exec` checks selected argument names against
  `dangerous_exec_patterns`.

Policy inspection rejects unknown DSL condition names and invalid field types.

For external semantic providers, prefer namespaced conflict kinds such as
`external_intent_plan_tool_gap`. Policies can then match the namespace with
`alignment_conflict_prefix: external_` without enumerating every model-specific
conflict label.
