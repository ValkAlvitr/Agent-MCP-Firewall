# P1-3 gateway 502 evidence

The owner requested continuation after the 58/860 incomplete run. This scope
implements the reported next step: content-free gateway exception evidence,
capture before cleanup, and zero-provider fault injection. It does not authorize
another evaluation, retry, holdout inspection, or changes to approved scoring.

The historical request has a matched execution_unknown audit event and a
client-side 502 AmbiguousToolCallError. Its underlying exception was not retained.
New diagnostics cannot establish that historical cause retroactively.

Use a structured gateway log with schema traceguard_gateway_failure.v1.
Record a fixed request phase, method, hashed request/session identities, and at
most three whitelisted exception records. A record contains only exception type,
HTTP status, transport cause type, attempt count and delivery-state enum. Never
serialize exception messages, traceback text, URLs, parameters, credentials,
request bodies or response bodies. Preserve the existing generic 502 response,
session retirement, taint and no-retry semantics.

At finalization, independently attempt accounting, audit snapshot and runtime
diagnostics before closing the Agent and runtime. Diagnostic capture stores only
validated structured gateway records and a minimal container-state projection
(service, status, running, OOM, exit code, restart count). Unknown log lines and
fields are discarded, with aggregate counts; raw logs are not archived. Capture
is limited to a tail of 200 lines and a byte/record validation budget. Capture
failure is an evidence error and never bypasses cleanup or permits scoring.

Using complete raw logs would capture the most detail but risks case/credential
disclosure. Audit-only exceptions would disappear precisely when audit persistence
fails. Structured logs plus container state cover that gap with a narrow schema.

Tests first reproduce absent gateway records and absent pre-cleanup snapshots.
Then inject timeout, connection loss, malformed transport response, audit failure
and backend exit using synthetic inputs. Verify distinguishable errors, exactly
one client tool request, retired session, unchanged generic response, no raw
prose in evidence, and cleanup. No real model or frozen dataset is used.

The backend-exit probe must report observed counts, not assume dispatch. A
terminal transport error can prevent the tool request from reaching the observer:
zero observed dispatches are accepted only with a recorded RetryBudgetExceeded,
SessionExpiredError or BackendClosedError; one dispatch is also permitted. More
than one is rejected. Control-transport attempt counts remain separate from tool
replay counts. Every failed probe must retain its content-free observation and
diagnostics, return nonzero, and still attempt cleanup.
