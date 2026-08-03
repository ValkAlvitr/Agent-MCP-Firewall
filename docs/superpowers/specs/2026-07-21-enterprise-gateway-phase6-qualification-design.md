# Enterprise Gateway Productization Phase 6 Qualification Design

## Goal

Qualify the Compose product against representative capacity, resilience,
security, upgrade, customer replay, and usability criteria. This phase produces
release evidence; it does not convert design targets into claims without measured
runs.

## Qualification Groups

- Capacity: 50 concurrent sessions and a short 200 requests/second peak, with
  measured local decision P95/P99, error rate, queue age, and resource usage.
- Fault injection: stop PostgreSQL, Control Plane, Worker, Qdrant, SOC receiver,
  and alignment provider independently; verify declared fail-closed, retry, and
  restart semantics.
- Security: unauthenticated access, RBAC escalation, SSRF, path traversal,
  oversized requests, slow connections, replay, credential leakage, policy and
  audit tampering.
- Upgrade/recovery: migration failure, image rollback, PostgreSQL restore,
  optional Qdrant restore, and post-restore consistency.
- Customer replay: redacted software-development, data-analysis, operations,
  and knowledge-base sequences; measure false positives, approvals, latency, and
  tuning effort.
- Usability: installation time, first protected connection, task completion,
  false positives, and approval handling time with independent pilot users.

## Evidence Rules

Reports record schema version, run identity hash, configuration hashes, counts,
quantiles, and pass/fail decisions. They exclude credentials, raw requests, raw
policy content, source paths, session tokens, and unbounded exceptions. A skipped
group is `not_run`, never `passed`.

## Release Gate

Release requires all required groups to be `passed`, or an explicit signed
exception with scope and expiration. Capacity/SLO claims are valid only for the
tested image, dependency set, host profile, and workload mix.
