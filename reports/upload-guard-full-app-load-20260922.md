# Full application upload occupancy

The complete isolated application candidate was exercised with authenticated,
incomplete 1 MiB POST requests through the published HAProxy TLS listener. Each
request sent one byte less than Content-Length and then waited for the natural
absolute body deadline. Fresh Compose projects and volumes were used for each
completed run.

| Same-source attempts | 408 responses | TLS pre-request rejections | HAProxy cgroup peak | After load | Recovery initialize |
| --- | --- | --- | --- | --- | --- |
| 100 | 100 | 0 | 123.57 MiB | 16.23 MiB | 200 |
| 128 | 100 | 28 | 125.20 MiB | 14.41 MiB | 200 |

At 384 MiB with the temporary 1.25 MiB buffer, a repeated full-application
128-attempt same-source run accepted 100 uploads and rejected 28 during TLS
admission. The accepted requests all returned 408, the peak was 128.26 MiB,
failcnt and oom_kill stayed zero, and the container did not restart. A fresh
authenticated initialize returned 200 afterward. The 28 TLS EOFs are expected
per-IP admission outcomes rather than HTTP application failures.

A second 384 MiB/1.25 MiB run with 100 attempts returned 100 HTTP 408 responses,
reached a 128.91 MiB HAProxy peak, and completed with zero failcnt, zero oom_kill,
and zero restarts. This confirms the single-direction result across separate
application fixtures.

A second 384 MiB/1.25 MiB run with 128 attempts reproduced the admission split:
100 HTTP 408 responses and 28 TLS EOF rejections. The peak was 120.99 MiB, with
zero failcnt, zero oom_kill, zero restarts, and a post-load authenticated
initialize status of 200.

A diagnostic run attempted to alternate 127.0.0.2 and 127.0.0.3 and reproduced
the same 100/28 split at a 127.09 MiB peak, with zero failcnt and a healthy
post-load initialize. Docker's published-port NAT path did not independently
prove that HAProxy observed two distinct source addresses, so this run is
retained as an admission observation and excluded from multi-source capacity
claims.

The 100 accepted uploads expired in 10.011–10.345 seconds in the first run and 10.011–10.333 seconds in the second. In the 128-attempt same-source run, the configured per-IP connection cap accepted 100 and rejected 28 before HTTP, observed by the client as TLS EOF. This is a connection rejection, not an HTTP response.

Mock MCP backend logs did not grow during either incomplete workload. A fresh
authenticated initialize returned 200 after each load. HAProxy cgroup v1 failcnt
and oom_kill remained zero, RestartCount remained zero, and all fixture resources
were removed. Other application services were healthy during the successful run.

The 512 MiB limit remains a roomy test fixture, not a production recommendation.
Measured HAProxy peaks do not include client, Nginx, gateways, databases or host
memory. This test uses one source identity; the earlier proxy-only multi-source
fixture covers 128 accepted uploads but is not the full application. Full-chain
multi-source load, final sizing and repeated runs remain pending.

The temporary 1.25 MiB HAProxy buffer was then repeated three times at a 256 MiB
limit with the full application and 100 incomplete uploads. All three runs returned
100 HTTP 408 responses, forwarded none to the backend, and completed with zero
failcnt and zero restarts. Observed HAProxy peaks were 123.00, 126.74 and 120.93
MiB. These runs qualify the single-direction screening behavior only; they do not
clear the combined upload-and-response pressure failure seen at 256/384 MiB with
the original 2 MiB buffer.

Two intermediate 128-run failures were harness aggregation errors: first an
expected TLS rejection was uncaught, then mixed results caused a KeyError. Services
remained running and fixture cleanup completed. The initial JSON is retained; the
second failure was overwritten by the successful final evidence and is described
here rather than treated as an application failure.

Evidence: upload-guard-full-app-load-100-20260922.json,
upload-guard-full-app-load-128-20260922.json, and
upload-guard-full-app-load-128-initial-20260922.json.
