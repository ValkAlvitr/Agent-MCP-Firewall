# Policy Release Workflow Design

## Goal

Add a local, auditable policy release workflow with separated drafting,
security review, publishing, and rollback responsibilities while preserving the
existing policy runtime and published-version history.

## State Machine

```text
draft -> in_review -> approved -> published -> rolled_back
             |             |
             +-> draft     +-> draft/rejected
```

Only `published` policy content is written to the configured policy file and
can affect runtime decisions. Draft, in-review, approved, and rolled-back
content remains in SQLite.

## Roles

| Role | Allowed actions |
|---|---|
| developer | create/update own draft, submit for review |
| security_reviewer | review, approve, reject; cannot publish |
| admin | publish approved release, rollback published release; cannot approve own release |

Approval and publication must be performed by different users. A release must
have an approved review before publication. Rejected or invalid transitions
fail closed without changing policy files or runtime state.

## Persistence

Add `policy_releases` with immutable release ID, policy path, revision number,
status, canonical config JSON, config SHA-256, creator, reviewer, publisher,
rollback target, notes, and timestamps. Add `policy_release_reviews` with
release ID, reviewer, decision, comment, and timestamp. Existing
`policy_versions` remains the published runtime history; publishing and
rollback create entries there rather than mutating prior rows.

Every transition writes a redacted audit event containing release ID, revision,
old/new status, actor role, and config hash. Raw policy values are not copied
into event detail beyond the release's stored canonical config.

## API and UI

Add authenticated Console routes for listing/creating releases, submitting
review, reviewing, publishing, and rolling back. Extend the existing policy
panel with release status, immutable hash, review comment, and role-appropriate
actions. Existing policy inspection, diff, and version-history routes remain
compatible.

## Testing

Use TDD for store transitions, transition authorization, same-user approval /
publication rejection, atomic publish/rollback file behavior, audit redaction,
API RBAC matrix, and Console rendering. Add an offline demo using a temporary
SQLite database and policy file. Verify existing policy profile/version tests,
full unit tests, offline demos, archive audit, and checksums.

## Non-goals

- Enterprise SSO, multi-tenant deployment, or distributed locking.
- Webhook/SIEM delivery.
- Changing runtime policy evaluation semantics.
