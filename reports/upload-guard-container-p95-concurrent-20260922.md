# Container P95 at four-session concurrency

Three matched, alternating-order pairs used the full isolated application. Four
fixed client workers each owned one authenticated MCP session, preventing invalid
concurrent requests on a single session. Each variant measured 1,000 tools/list
requests. Every request opened a new client TLS connection. Baseline published
Nginx directly; guard published HAProxy and forwarded over the trusted TLS hop.

| Pair | Baseline P95 ms | Guard P95 ms | Difference ms | Baseline req/s | Guard req/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| 7 | 14.195 | 18.636 | +4.442 | 381.7 | 284.9 |
| 8 | 14.681 | 18.219 | +3.538 | 365.0 | 290.1 |
| 9 | 15.552 | 18.775 | +3.224 | 352.9 | 285.1 |

All 6,000 measured requests succeeded. Median P95 was
14.681 ms baseline and 18.636 ms guard;
median paired overhead was 3.538 ms. Median throughput
was 365.0 versus 285.1 req/s, a
-21.9% change. Every P95 remained below 30 ms.

The proxy cost is materially larger than the approximately one-millisecond
sequential result. The extra client-side and upstream TLS work is paid concurrently,
so CPU/scheduling and handshake throughput contribute. This is evidence for this
four-worker shape, not proof of the exact cause or a saturation curve.

An initial harness version scheduled requests freely and allowed two threads to use
the same logical session; its assertion failed. The corrected version uses one
exclusive session per worker. The failed fixture was cleaned and retained as
upload-guard-full-app-p95-concurrency-harness-failure-20260922.json.

This is still not production qualification: only three pairs, one concurrency
level, synthetic upstream, WSL2 Docker, new TLS per request, and incomplete final
service resource limits. A concurrency sweep and bounded client keepalive are the
next meaningful measurements. All fixture resources were removed.
