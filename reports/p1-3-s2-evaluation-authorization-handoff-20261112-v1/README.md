# S2 Evaluation Authorization Handoff

This directory contains a pending project-owner decision template for the two bounded S2 tracks. It is not an authorization. The current work implements and tests synthetic fixtures only; it does not read encrypted S2 records, run an Agent/model, evaluate frozen labels, publish results, or change production policy.

Copy `owner-evaluation-decision.TEMPLATE.json` to a new revision. Bind the exact frozen artifact hashes after the custodian independently verifies the encrypted-volume bytes. Approve each track separately and identify the exact source commit, runtime/container, model or provider (if any), policy, tools, data categories, transmission boundary, case selection, repetitions, metrics, denominators, thresholds, uncertainty method, budgets, timeouts, stop rules, incident contact, and evidence-retention period.

For provider-backed work, include the approved provider terms, region, retention/deletion commitments, and the exact task/workspace data that may be transmitted. The Agent must never receive gold labels or adjudication rationale. A local-only decision must explicitly say so and still identify the target, input adapter, access scope, budget, and stop rules. Do not infer family-cluster intervals without verified family mappings.

Keep `status` as `pending_owner_decision`, `decision` as `null`, and all authorization values `false` until the owner personally completes and signs a new revision. Include an actual ISO-8601 timestamp with timezone and disclose identity-verification limits. Do not overwrite the template.

After signing, create a separate `SHA256SUMS` that binds the signed decision file. Give the exact path and hash to the auditor for a read-only preflight. The auditor must verify decision semantics, source seals, target binding, data access, isolation, and output controls before any real-data access or model-backed run. Evaluation approval does not approve publication, production use, policy changes, or prompt tuning; each requires a separate decision.
