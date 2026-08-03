# Batched Audit Outbox Design

The Phase 6 preflight proves that the Gateway decision path meets its latency
targets while the audit outbox worker drains more slowly than the 200 RPS job
production rate. The Worker currently sends one committed SQL statement for
the audit-session mirror and each trace event, making network round trips the
bottleneck.

The audit Store will expose one operation that writes a complete outbox trace.
It opens one audit PostgreSQL transaction, inserts the mirrored audit session
with `ON CONFLICT (id) DO NOTHING`, and sends all event rows through the same
cursor with the existing partial `outbox_event_id` conflict target. It commits
only after every event insert succeeds. The Worker will call that operation,
then complete the primary worker job as it does today.

Retries remain safe: a retry after the audit transaction commits but before
the primary completion sees the existing session and ignores all event IDs.
No credentials, schemas, or Gateway request behaviour change. The acceptance
gate is a 200 RPS preflight whose primary `gateway_trace_expand` backlog drains
to zero after the workload, with no dead-letter jobs, before the formal
120-second warm-up and 900-second measurement are run.
