# Container P95 with bounded client keepalive

Three matched alternating-order pairs used four fixed workers and four exclusive
authenticated MCP sessions. Each variant measured 1,000 tools/list requests.
Unlike the new-connection experiment, each worker reused its HTTPSConnection;
connect calls were instrumented directly. Baseline exposed Nginx. Guard exposed
HAProxy, which forwarded to Nginx on the trusted TLS hop.

| Pair | Baseline P95 ms | Guard P95 ms | Difference ms | Baseline req/s | Guard req/s | Client connects baseline / guard |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 11 | 14.319 | 13.698 | -0.621 | 337.7 | 372.0 | 12 / 4 |
| 12 | 14.622 | 14.299 | -0.323 | 338.4 | 357.1 | 12 / 4 |
| 13 | 14.140 | 14.090 | -0.051 | 343.4 | 359.6 | 12 / 4 |

All 6,000 measured requests succeeded. Median P95 was
14.319 ms baseline and 14.090 ms guard.
The median paired difference was -0.323 ms. Median
throughput was 338.4 versus 359.6 req/s,
a +6.3% change. Every P95 remained below 30 ms.

Baseline made 12 client connect calls per run because Nginx closes a keepalive
connection after 100 requests. With four workers handling about 250 requests each,
three connections per worker are expected. Guard made four client connections per
run: HAProxy kept the client side open while its Nginx-facing connections obeyed
the downstream boundary. This changes where bounded rotation occurs; the report
does not count HAProxy-to-Nginx or Nginx-to-gateway connections.

The large penalty seen with a new TLS connection per request disappeared in this
shape. The guard's paired P95 differences were small and changed sign; these three
pairs do not prove a performance improvement. They do show that bounded client
keepalive is essential to the candidate's latency and throughput behavior.

Trial 10 began before connect-call instrumentation was added and is excluded from
this comparison. Its requests succeeded, but it cannot substantiate reuse.
Remaining limits: one concurrency level, synthetic upstream, WSL2 Docker, fresh
services each run, and incomplete final resource limits. All fixture resources
were removed; base Compose and dist remain unchanged.
