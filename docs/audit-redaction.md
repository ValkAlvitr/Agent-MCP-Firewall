# Audit credential redaction

New audit writes use `traceguard.audit_redaction.redact_audit`. The filter
creates a detached copy; tool execution, policy evaluation and approval binding
hashes continue to use original inputs.

Covered boundaries include storage-safe GuardEvent/source provenance
serialization, TraceRecorder, SQLite and PostgreSQL trace inserts, PostgreSQL
batch inserts, trace outbox enqueue/expansion, pending approval display records,
audit session text/metadata, authentication detail, and SOC event export.
Outbox hashes are calculated over the sanitized event rows.

Sensitive fields are recognized recursively, with case and separator
normalization (Authorization, cookies, passwords, API keys, tokens, client
secrets, private keys and credential fields). Text filtering covers Bearer/Basic
authentication, credential assignments, PEM private keys, URL userinfo and
sensitive query parameters. Known credential values from the original runtime
event are also removed from derived audit evidence. Agent plans, plan steps and
plan previews are suppressed in audit copies because arbitrary free text cannot
be reliably classified. Tool names, ordinary paths, decisions, risk levels,
policy IDs and provenance hashes remain available.

Source `redacted` and `hash_only` modes retain their existing behavior.
`synthetic_full` does not bypass credential filtering at audit boundaries.
This filter is not a general personal-data detector: unlabelled private text in
arbitrary tool arguments is not guaranteed to be recognized. Applications must
avoid supplying unnecessary secrets and use restrictive source storage modes.

This change protects newly written records. Existing databases, HTML reports,
JSON artifacts, backups and already delivered SOC messages are not rewritten.
Regenerate evidence before publishing new hashes; old signed evidence should not
be silently modified. Operational configuration/credential stores are outside
this audit-copy mechanism.

Regression command:

```bash
python3 -m unittest tests.test_audit_redaction tests.test_security_boundaries tests.test_readonly_policy tests.test_store tests.test_postgres_store_unit
```

PostgreSQL write-path tests inspect bound parameters using a fake connection;
a live PostgreSQL deployment test is a separate acceptance step.

## Historical local cleanup

Use the offline migration with application writers stopped:

```bash
python3 -m traceguard.audit_cleanup --out /tmp/audit-cleanup-scan.json
python3 -m traceguard.audit_cleanup --apply \
  --backup-dir /home/zhyann/.local/state/traceguard/audit-cleanup-backups \
  --out reports/audit-cleanup.json
```

The default is scan-only. Apply requires a private backup directory outside the
repository. It sanitizes the root/data SQLite audit tables and report JSON,
JSONL, escaped JSON in HTML pre blocks, and visible HTML text. It rejects
symlink inputs and busy/WAL databases. Audit-table updates are transactional;
secure deletion and VACUUM remove obsolete SQLite pages. Operational MCP
configuration and login/session records are not modified. Outbox event hashes
are recomputed after redaction. Backups contain original sensitive data and
must remain access-restricted; restoring one reintroduces historical content.

The 2026-09-19 local cleanup changed 687 database rows across four databases.
See `reports/audit-cleanup.json` for the file inventory, original/final hashes,
backup directories and post-cleanup scan. Mounted-filesystem evidence publisher
incompatibility caused the first report-writing attempt to fail; its database
changes completed and its manifest remains in the first backup directory.
The offline tool now uses same-directory atomic replacement after backup.

A clean scan means no changes under this tool's supported rules and scope.
Frozen release archives, evidence datasets, dist packages, logs, HTML
attributes/scripts, external PostgreSQL, Git history and private backups are
excluded. The tool neither declares all secrets removed nor requalifies old
accuracy/capacity evidence. Modified historical report hashes are invalidated;
regenerate qualification evidence before publication instead of updating old
claims or signatures to make them appear current.

## Performance follow-up

The redactor now caches field classification within one call and avoids regex
passes when required delimiters are absent. No payload or credential cache
survives a call, and runtime/recorder/store defenses remain enabled. See
`reports/regression-audit-redaction/optimization/performance.json` for the
same-process before/after CPU measurements and source hashes. These measurements
are not production capacity qualification.

PostgreSQL `add_events` uses parameterized multi-row INSERT statements of at
most 500 rows each. All chunks share one synchronous transaction; a failure in
any chunk rolls back the whole batch. Every payload is redacted before SQL
execution. Chunking bounds SQL parameter counts, not total batch memory.
Real PostgreSQL tests in `tests.test_postgres_batch_integration` cover a
11,001-event generator, redaction, literal SQL-like text, and rollback after a
later chunk fails. See `reports/gateway-multirow-insert-20260920.md` for the
local load comparison and its limits.
