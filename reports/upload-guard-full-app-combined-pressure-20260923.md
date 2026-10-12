# Full application combined-pressure smoke

The corrected fixture was tested twice through the isolated full application with
a temporary 384 MiB HAProxy limit and 1.25 MiB buffer. Each run combined 32
incomplete 1 MiB uploads with eight slow readers, each receiving an independent
64 KiB synthetic response.

- All 32 incomplete uploads returned HTTP 408 and none reached the mock backend.
- All eight large-response requests returned HTTP 200 and reached the mock
  backend; the clients held the response bodies unread during the memory sample.
- HAProxy cgroup peaks were 62.5 MiB and 60.5 MiB; both trials had zero
  `memory.failcnt`, zero `oom_kill`, and no container restart.
- An authenticated initialize returned HTTP 200 after load.

Both corrected runs returned 32 HTTP 408 uploads and eight HTTP 200 responses;
none of the incomplete uploads reached the backend. Each run had zero
`memory.failcnt`, zero `oom_kill`, no guard restart, and authenticated initialize
returned HTTP 200 after load. This is repeatable full-chain smoke evidence only,
not production memory qualification. Earlier 8-, 12- and 16-response trials used
the mutating mock and are superseded for response-size and memory conclusions;
their upload-deadline observations remain valid.

The prior failure shape, 32 incomplete uploads plus 16 independent 64 KiB slow
responses, was also repeated twice with the corrected mock. Both runs returned
32 HTTP 408 uploads and 16 HTTP 200 responses, with no incomplete request reaching
the backend. HAProxy peaks were 60.8 MiB and 58.7 MiB; failcnt, OOM and restart
counts were zero, and post-load authentication returned 200. This closes the
fixture-specific 502/timeout investigation for that workload shape, while still
falling short of production memory qualification.

The earlier 15/16-client 64 KiB response-only runs were misleading. Traceback
capture showed `MCPHTTPProtocolError` raised by `_read_exchange` after its 1 MiB
body limit was exceeded. The mock returned a shared global `PROFILES` object, and
`large_mock.py` appended 64 KiB to that same tool description for every concurrent
request. The fixture therefore grew successive response bodies cumulatively until
one crossed the gateway limit; this was fixture state contamination, not a
production concurrency boundary.

`large_mock.py` now deep-copies each response before adding the synthetic payload.
After that fix, a 16-client response-only rerun returned 16 HTTP 200 responses;
all 16 large requests reached the mock backend, peak HAProxy cgroup usage was
17.9 MiB, failcnt and restart count were zero, and post-load authentication
returned 200. The previous 48–64 KiB threshold inference is withdrawn. The two
corrected combined-load reports below now provide fixed-size response smoke data,
but do not qualify production capacity.

Earlier harness attempts with 4 MiB and 256 KiB responses returned application
502s; a 32-client 16 KiB response attempt had nine client timeouts. Those attempts
were rejected as invalid pressure evidence. The 8-client fixture with 64 KiB
per-request additions completed cleanly, but its response sizes also grew across
calls and it is not fixed-size response evidence.

Evidence: `upload-guard-full-app-combined-load-20260923.json`,
`upload-guard-full-app-combined-load-repeat2-20260923.json`,
`upload-guard-full-app-combined-load-resp12-20260923.json`, and
`upload-guard-full-app-combined-load-resp16-20260923.json` plus
`upload-guard-full-app-combined-load-resp16-timeout45-20260923.json`,
`upload-guard-full-app-combined-load-resp15-upload0-20260923.json`, and
`upload-guard-full-app-combined-load-resp16-upload0-20260923.json`, and
`upload-guard-full-app-combined-load-resp16-1k-upload0-20260923.json`,
`upload-guard-full-app-combined-load-resp16-16k-upload0-20260923.json`,
`upload-guard-full-app-combined-load-resp16-32k-upload0-repeat2-20260923.json`,
`upload-guard-full-app-combined-load-resp16-48k-upload0-20260923.json`, and
`upload-guard-full-app-combined-load-resp16-64k-upload0-repeat2-20260923.json`.
The sanitized traceback and corrected-fixture confirmation are
`upload-guard-full-app-resp16-64k-root-cause-20260923.json` and
`upload-guard-full-app-resp16-64k-fixture-copy-20260923.json`. The earlier
body-capture result is retained as superseded evidence in
`upload-guard-full-app-resp16-64k-errorbody-20260923.json`. Corrected combined
trials are `upload-guard-full-app-combined-pressure-fixed-fixture-1-20260923.json`
and `upload-guard-full-app-combined-pressure-fixed-fixture-2-20260923.json`.
The corrected 32-upload/16-response repetitions are
`upload-guard-full-app-combined-pressure-32up-16resp-fixed-1-20260923.json` and
`upload-guard-full-app-combined-pressure-32up-16resp-fixed-2-20260923.json`.
At the next response level, two corrected 32-upload/32-response runs also passed:
each returned 32 HTTP 408 uploads and 32 HTTP 200 responses, with peaks of 61.4
and 56.6 MiB, zero failcnt/restarts, and post-load authentication 200. Evidence:
`upload-guard-full-app-combined-pressure-32up-32resp-fixed-1-20260923.json` and
`upload-guard-full-app-combined-pressure-32up-32resp-fixed-2-20260923.json`.

The next 32-upload/64-response test did not pass. With a 45-second client wait,
52 responses returned 200 and 12 clients timed out; with a 60-second wait, 62
returned 200 and two returned HTTP 504. The latter run reached the mock backend
for 62 large requests, peaked at 68.1 MiB, and still had zero failcnt, zero OOM
and no restart. A 64-response-only control returned 64 HTTP 200 responses, so
the failure is specific to contention between incomplete uploads and the higher
response count in this full chain. The gateway's configured backend request
timeout is 10 seconds while the edge proxy allows 60 seconds; the sanitized
92-byte non-JSON 504 bodies do not identify whether the timeout was emitted by
Nginx or an upstream gateway path. These are capacity-boundary observations, not
production SLA measurements; the failed reports are
`upload-guard-full-app-combined-pressure-32up-64resp-failed-20260923.json` and
`upload-guard-full-app-combined-pressure-32up-64resp-timeout60-failed-20260923.json`.
An additional 60-second rerun with safe response-header capture passed completely:
32 uploads returned 408 and all 64 responses returned 200, with 64 backend large
requests, a 66.8 MiB peak, zero failcnt/OOM and no restart. The mixed result means
this load shape is intermittent under the fixture and requires repeated controlled
trials before any capacity claim; evidence is
`upload-guard-full-app-combined-pressure-32up-64resp-fixed-headerdiag-20260923.json`.
Reducing incomplete uploads to 16 did not remove the issue: a 16-upload/64-response
run returned 61 HTTP 200 and three HTTP 504 responses. Each 504 had the Nginx
default `text/html` content type, not a gateway JSON error; 61 large requests
reached the backend and peak HAProxy usage was 47.9 MiB with zero failcnt/OOM.
All clients use one fixture Authorization identity, which consistent-hashes them
to one gateway. That gateway's HTTP backend adapter has a 20-connection pool, so
queueing beyond that pool is the leading explanation for this intermittent
single-principal boundary. It remains an observation, not a production limit.

A controlled 16-principal comparison distributed the same 64 response sessions
across all three gateways. Two independent 16-upload/64-response trials both
returned 16 HTTP 408 uploads and 64 HTTP 200 responses, with all large requests
reaching the backend, zero failcnt/OOM/restarts, and healthy post-load
authentication. Nginx route counts had the same 60/37/99 shape in both trials
(including initialize, notification and request traffic); HAProxy peaks were
49.4 and 35.6 MiB. This supports single-principal gateway concentration as the
main cause of the intermittent 504s, but does not prove the backend pool is the
only contributing limit. Evidence:
`upload-guard-full-app-combined-pressure-16up-64resp-16principals-1-20260923.json`
and
`upload-guard-full-app-combined-pressure-16up-64resp-16principals-2-20260923.json`.

As a single-principal midpoint, two 16-upload/48-response trials both completed
with 16 HTTP 408 uploads and 48 HTTP 200 responses. All 48 large responses reached
the backend; HAProxy peaks were 36.5 and 37.0 MiB, with zero failcnt/OOM/restarts
and healthy post-load authentication. This establishes a repeatable local fixture
observation below the intermittent 64-response shape. It is not a per-principal
admission limit or production capacity qualification. Evidence:
`upload-guard-full-app-combined-pressure-16up-48resp-single-1-20260923.json` and
`upload-guard-full-app-combined-pressure-16up-48resp-single-2-20260923.json`.

The next single-principal midpoint, 16 uploads plus 56 responses, also passed in
two independent trials. Both returned 16 HTTP 408 uploads and 56 HTTP 200
responses, and all 56 large responses reached the backend. HAProxy peaks were
47.2 and 39.8 MiB; failcnt, OOM and restart counts remained zero, with healthy
post-load authentication. This moves the highest repeated passing observation to
56 responses. Because the 64-response results are themselves intermittent, it
does not establish a deterministic 57–64 boundary or a production admission
limit. Evidence:
`upload-guard-full-app-combined-pressure-16up-56resp-single-1-20260923.json` and
`upload-guard-full-app-combined-pressure-16up-56resp-single-2-20260923.json`.

The 16-upload/60-response midpoint passed twice as well. Both trials returned 16
HTTP 408 uploads and 60 HTTP 200 responses, with all 60 large responses reaching
the backend. HAProxy peaks were 39.9 and 40.1 MiB; failcnt, OOM and restart counts
were zero, and post-load authentication remained healthy. This is the highest
repeated single-principal passing observation so far. The mixed 64-response
results still make the boundary intermittent, so 60 is not a production
admission limit or capacity qualification. Evidence:
`upload-guard-full-app-combined-pressure-16up-60resp-single-1-20260923.json` and
`upload-guard-full-app-combined-pressure-16up-60resp-single-2-20260923.json`.

The 16-upload/62-response midpoint passed twice. Both trials returned 16 HTTP 408
uploads and 62 HTTP 200 responses, and all 62 large responses reached the backend.
HAProxy peaks were 51.8 and 42.4 MiB; failcnt, OOM and restart counts were zero,
with healthy post-load authentication. This is the highest repeated passing point
before the intermittent 64-response observations, but it remains local smoke
evidence and is not a production admission limit. Evidence:
`upload-guard-full-app-combined-pressure-16up-62resp-single-1-20260923.json` and
`upload-guard-full-app-combined-pressure-16up-62resp-single-2-20260923.json`.

At 16 uploads plus 63 responses, the first trial passed with 63 HTTP 200
responses. The second trial exposed the intermittent boundary: 62 responses were
HTTP 200 and one was a 92-byte HTML HTTP 504; only 62 large requests reached the
backend. HAProxy peaked at 51.7 MiB and 40.3 MiB respectively, with zero failcnt,
OOM or restart in both trials. The failure is therefore upstream/queueing
contention rather than cgroup exhaustion. Evidence:
`upload-guard-full-app-combined-pressure-16up-63resp-single-1-20260923.json` and
`upload-guard-full-app-combined-pressure-16up-63resp-single-2-failed-20260923.json`.

An additional 16-upload/64-response trial returned 62 HTTP 200 responses and two
client `TimeoutError` results; 62 large requests reached the backend. HAProxy
peaked at 51.6 MiB with zero failcnt, OOM or restart. Together with the previous
64-response pass and 504 outcomes, this confirms a non-deterministic
single-principal contention boundary rather than a memory limit. Evidence:
`upload-guard-full-app-combined-pressure-16up-64resp-single-3-timeout-20260923.json`.

As a controlled identity-distribution comparison, two 16-upload/64-response
trials using two principals both passed with 64 HTTP 200 responses. All large
responses reached the backend; HAProxy peaks were 49.8 and 37.9 MiB, with zero
failcnt/OOM/restarts and healthy post-load authentication. The route counts
showed traffic split between two gateways (96/99 and 99/96 request shapes, plus
bootstrap traffic). This supports principal concentration as the leading cause
of the single-identity failures, while leaving per-principal admission policy
unresolved. Evidence:
`upload-guard-full-app-combined-pressure-16up-64resp-2principals-1-20260923.json`
and
`upload-guard-full-app-combined-pressure-16up-64resp-2principals-2-20260923.json`.

The same 16-upload/64-response workload was repeated with four principals. Both
trials returned 64 HTTP 200 responses and 16 HTTP 408 uploads, with all 64 large
requests reaching the backend. HAProxy peaks were 51.4 and 38.0 MiB; failcnt,
OOM and restart counts were zero. Route counts split across all three gateways
in the expected 48/49/99 shape (including bootstrap traffic). Four principals
therefore adds no observed benefit over the two-principal control in this fixture;
production identity distribution still requires measurement. Evidence:
`upload-guard-full-app-combined-pressure-16up-64resp-4principals-1-20260923.json`
and
`upload-guard-full-app-combined-pressure-16up-64resp-4principals-2-20260923.json`.

An eight-principal comparison also passed twice with all 64 responses returning
HTTP 200 and all large requests reaching the backend. HAProxy peaks were 37.7 and
38.0 MiB, with zero failcnt/OOM/restarts. Traffic split across all three gateways
in the same 51/72/73 shape in both trials. Since the two-principal controls already
passed, this adds distribution evidence rather than a new capacity claim. Evidence:
`upload-guard-full-app-combined-pressure-16up-64resp-8principals-1-20260923.json`
and
`upload-guard-full-app-combined-pressure-16up-64resp-8principals-2-20260923.json`.
