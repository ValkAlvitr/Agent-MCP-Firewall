# PostgreSQL audit batching follow-up

The gateway creates a request-scoped PostgreSQL connection. Stage sampling
observed mean connection setup 6.633 ms, audit batch 12.264 ms, runtime evaluation
3.212 ms and backend request 2.257 ms. Timings include instrumentation overhead
and are not exclusive additive spans.

Audit inserts now use psycopg executemany inside the existing synchronous
transaction. Redaction happens before binding; commit and rollback remain
mandatory. No connection sharing or session/approval policy changes were made.
A follow-up instrumented run observed audit batch mean 9.048 ms, but P95 changed
from 35.359 to 36.826 ms. This does not establish an end-to-end improvement.

Without instrumentation, the latest 4-session/100-request smoke reported
P95 35.155 ms and P99 39.19 ms,
zero errors, and 32/32 acceptance checks passed, including ten real PostgreSQL
tests. Forty related unit tests and an additional batch rollback regression
passed. All owned processes and runtime files were cleaned up.

This short closed-loop fixture test does not qualify production capacity.
Connection setup should be profiled further before choosing any pooling design;
shared backend sessions must remain prohibited. Docker is still unavailable.
The current dist package predates these source changes and is not rebuilt here.

Evidence: gateway-stage-profile-20260920.json, gateway-batch-profile-20260920.json,
and gateway-batch-smoke-20260920.json. The profiling wrapper records aggregate
counts and times only, never request arguments, credentials or backend results.
