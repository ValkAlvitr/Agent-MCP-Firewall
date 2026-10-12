# Upload guard audit checkpoint — 2026-09-22

The experimental candidate now has real Docker evidence for proxy startup, full
application startup, authentication, MCP session continuity, PostgreSQL audit
creation, trusted-hop network isolation, incomplete-upload deadlines, cgroup v1
memory observation, explicit and bounded automatic OOM restart, and matched local
latency experiments. This remains an experimental candidate.

## Current decision

Do not promote it into default Compose or rebuild dist yet. No production memory
limit has been selected. Combined-pressure testing with the original 2 MiB buffer at
256/384 MiB hit cgroup allocation failcnt, 512 MiB passed one fixture with only about
13% headroom, and a later 256 MiB single-upload probe reproduced a worker exit 137
and automatic container restart under
connection pressure. Unhealthy-running recovery requires an external mechanism,
and P95 is not stable under all tested identity distributions. The local 30 ms
boundary was crossed between nine and ten concurrent sessions pinned to one gateway.
With sixteen principals, consistent-hash skew produced a matched pair above 30 ms
for both baseline and guard.

A temporary 1.25 MiB HAProxy buffer passed one full-application 256 MiB run with
100 incomplete uploads: all requests returned 408, none reached the backend, and
the observed peak was about 123 MiB with zero failcnt or restart. This is a useful
screening result for the smaller buffer, not a production memory qualification;
combined upload and response pressure still needs repeated full-application runs.
In the proxy-only combined fixture, the same 1.25 MiB buffer still reached the
256 MiB cgroup limit and recorded 5101 allocation failures, so it does not resolve
the combined-pressure blocker at that limit. At 384 MiB, four valid proxy-only
combined trials passed with peaks of 324.09–343.45 MiB and zero failcnt; later
Compose-start failures are excluded as environment failures. This makes
384 MiB a candidate for further qualification, not a selected production limit;
full-chain repetition, response-size policy, host headroom and longer soak testing
remain open.

The extra HAProxy hop costs about one millisecond in sequential/new-TLS and matched
multi-principal tests. With four concurrent new-TLS clients it cost more, while
bounded client keepalive removed that large penalty. Keepalive behavior is thus a
required part of capacity planning, not an optional optimization assumption.

Under the 384 MiB/1.25 MiB candidate fixture, three four-lane keepalive pairs had
baseline and guard P95 medians of 13.649 and 13.085 ms. Three four-lane fresh-TLS
pairs had medians of 14.087 and 17.876 ms, with a 3.416 ms paired-difference
median. A matched 16-principal keepalive trial measured 8.252 ms baseline and
8.446 ms guard with the same 253/254/507 route-count shape. All of these runs had
zero errors; they remain local candidate evidence rather than a production SLA.

## Security and redaction checkpoint

A focused scan covered dated upload-guard JSON and Markdown evidence and found no
Bearer token, password-bearing PostgreSQL URI, private key block or temporary
credential-directory path. It does not replace a full-repository secret scanner.
Forty-one audit-redaction, security-boundary, generator, fixture and Compose
tests passed.
`git diff --check` passed for the candidate and diagnostic files.

The earlier 16-client/64 KiB response-only 502 was traced to the mock fixture:
`large_mock.py` mutated a shared global tool description, cumulatively growing
responses until `_read_exchange` correctly enforced its 1 MiB body limit. The
fixture now deep-copies responses before adding synthetic payload. A corrected
16-client/64 KiB rerun returned 16 HTTP 200 responses with zero cgroup failures
and healthy post-load authentication. The prior 48–64 KiB threshold claim is
withdrawn; production promotion, P95 and memory qualification remain unchanged.
The corrected 32-upload/eight-response combined smoke then passed twice, with
HAProxy peaks of 62.5 and 60.5 MiB, zero failcnt/restarts, and healthy
post-load authentication. These remain local fixture results, not a selected
production memory limit. Repeating the former failure shape with 32 uploads and
16 fixed-size responses also passed twice, with peaks of 60.8 and 58.7 MiB. The
fixture-specific 502/timeout has been cleared for these tested shapes; this does
not establish a production capacity limit.
Two higher-load corrected runs with 32 uploads and 32 independent responses also
passed, with HAProxy peaks of 61.4 and 56.6 MiB. This broadens candidate smoke
evidence but does not select a production memory limit.
At 32 uploads plus 64 responses, the first run had 12 client timeouts; a 60-second
repeat improved to 62 HTTP 200 and two HTTP 504 responses, with a 68.1 MiB peak
and no cgroup failure or restart. A 64-response-only control passed, so this is a
full-chain contention boundary observation rather than a memory limit selection.
The gateway backend timeout is 10 seconds and the edge timeout is 60 seconds; the
sanitized 504 body does not establish which layer emitted the two 504 responses.
A subsequent 60-second rerun passed with 32 HTTP 408 uploads and 64 HTTP 200
responses, peak 66.8 MiB, and no cgroup failure or restart. The mixed outcome
marks this load shape as intermittent and unqualified.
Reducing uploads to 16 still produced 61 HTTP 200 and three Nginx HTML 504
responses at 64 responses. Because all fixture requests share one Authorization
identity, consistent hashing concentrates them on one gateway whose HTTP backend
pool is limited to 20 connections; this is the leading single-principal queueing
explanation and requires explicit admission/capacity testing.
With the same 16-upload/64-response workload distributed over 16 principals, two
trials returned all 64 responses as HTTP 200 and routed across all three gateways
with the same 60/37/99 count shape. This supports concentration on one gateway as
the primary cause, while single-principal admission policy remains unresolved.
Two single-principal midpoint trials at 16 uploads and 48 responses both passed:
all uploads returned 408, all responses returned 200, and HAProxy peaks were 36.5
and 37.0 MiB with zero failcnt/OOM/restarts. This is a repeated local observation
below the intermittent 64-response shape, not a production admission threshold.
Two further single-principal trials at 16 uploads and 56 responses also passed,
with all 56 responses returning 200, peaks of 47.2 and 39.8 MiB, and zero
failcnt/OOM/restarts. This raises the repeated local passing observation to 56;
the intermittent 64-response outcome does not define a deterministic numeric
boundary, and 56 is not a production admission threshold.
Two additional trials at 16 uploads and 60 responses passed with all 60 responses
returning 200, peaks of 39.9 and 40.1 MiB, and zero failcnt/OOM/restarts. This is
the highest repeated local passing observation so far. The intermittent 64-response
outcome still does not define a deterministic boundary, and 60 is not a production
admission threshold.
Two trials at 16 uploads and 62 responses also passed, with all 62 responses
returning 200, peaks of 51.8 and 42.4 MiB, and zero failcnt/OOM/restarts. This is
the highest repeated passing point before the intermittent 64-response results;
it remains local smoke evidence and is not a production admission threshold.
The next 63-response pair was mixed: one trial passed all 63 responses, while the
other returned 62 HTTP 200 responses and one 92-byte HTML HTTP 504, with only 62
large requests reaching the backend. Both trials had zero failcnt/OOM/restarts;
the mixed result is consistent with the single-principal queueing boundary and
does not indicate memory exhaustion.
An additional 64-response single-principal trial returned 62 HTTP 200 responses
and two client timeouts, again with 62 backend large requests and zero
failcnt/OOM/restarts. Combined with the earlier full pass and HTML 504 results,
this confirms a non-deterministic contention boundary rather than a memory limit.
Two controlled 16-upload/64-response trials using two principals both returned all
64 responses as HTTP 200, with 64 backend large requests, zero failcnt/OOM/restarts
and route counts split across two gateways. This strengthens the conclusion that
single-principal consistent-hash concentration is the leading cause; it does not
define a production per-principal limit.
Two further trials using four principals also returned all 64 responses as HTTP
200, with route counts split across all three gateways and zero failcnt/OOM/
restarts. This adds no observed benefit over two principals in the fixture, but
production identity distribution remains unvalidated.
Two eight-principal trials also returned all 64 responses as HTTP 200, with the
same three-gateway distribution shape and zero failcnt/OOM/restarts. This confirms
that additional identity count changes routing distribution but does not alter the
local conclusion already shown by the two-principal controls.

The gateway candidate now implements per-principal session admission. The default
candidate budget is 32 active sessions per stable `client_id`; a new session above
that budget receives HTTP 429 with `Retry-After: 1`, and DELETE, expiry and failed
session cleanup release the slot. Unit coverage includes rejection, release and
strict configuration validation. A Docker full-app control with two principals and
64 responses passed under the default budget, returning 64 HTTP 200 responses with
zero cgroup failures. The value 32 remains an implementation default, not a
production-approved limit.
The gateway also exposes a private `/metrics` endpoint backed by the existing
Prometheus renderer. It reports hashed-principal active sessions, admission
rejections and upstream timeouts; raw client IDs, tokens and Authorization values
are excluded. Gateway/metrics tests and the focused regression suite pass.

Default docker-compose.yml, deploy/nginx/traceguard.conf and HAProxy configuration
retain their recorded hashes. The candidate generator changed intentionally to emit
`restart: on-failure:3`; it remains outside default Compose. The diagnostic harness
contains deterministic tokens only in memory for matched hash placement; reports
store route counts and digests, not token values.

## Remaining promotion gates

- Redesign/measure combined connection buffers and repeat memory qualification; the original 2 MiB buffer failed combined pressure at 256/384 MiB, while 1.25 MiB passed a limited 384 MiB fixture. 512 MiB is only a fixture and is not selected.
- Define alert/operator behavior for retry exhaustion and running-but-unhealthy service states.
- Calibrate the per-principal admission budget using production-like repeated trials; the implementation default of 32 is not yet a production-approved limit, and connection/IP limits are not equivalent.
- Validate representative identity distribution and upstream work under final CPU/memory limits.
- Establish a production P95 methodology with repeated concurrent runs and an explicit load target.
- Review trusted-hop subnet collision and certificate UID 99 provisioning on the target host.
- Only after those gates, decide whether to generate an optional Compose profile and rebuild dist.

Structured result: [JSON](upload-guard-final-audit-20260922.json).
