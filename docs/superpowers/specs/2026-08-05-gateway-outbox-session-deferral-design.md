# Gateway Outbox Session Deferral Design

## Goal

Remove the duplicate primary-database `audit_sessions` write from the Gateway
request path while retaining durable audit delivery and worker retry safety.

## Design

`create_gateway_trace_outbox` will atomically insert only the durable
`gateway_trace_expand` worker job in the primary PostgreSQL database. Its
payload already contains the session ID and every event required to build the
audit record. The Worker continues to lease the job, write the session mirror
and events to the independent audit PostgreSQL database in one batch
transaction, and only then marks the primary job complete.

## Consistency And Recovery

Audit sessions become visible after Worker consumption rather than directly at
Gateway response time. If audit writing fails, the primary job remains leased
until expiry and existing retry behavior reprocesses it. No request payloads,
credentials, or DSNs are logged.

## Verification

Tests will verify that the primary outbox transaction contains the job but no
session insert, and that the existing Worker batch writer preserves the audit
session and all idempotent events. Qualification repeats the bounded 200 RPS
smoke before any formal run.
