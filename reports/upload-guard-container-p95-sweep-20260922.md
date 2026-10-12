# Keepalive concurrency sweep and 30 ms boundary

The full container application was tested with fixed client workers. Every worker
owned one authenticated MCP session and one reusable HTTPS connection. Each run
measured 1,000 tools/list calls. Baseline exposed Nginx directly; guard exposed
HAProxy over the trusted TLS hop. All measured requests succeeded.

| Concurrent sessions | Pairs | Baseline median P95 ms | Guard median P95 ms | Baseline median req/s | Guard median req/s |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1 | 6.099 | 7.222 | 189.5 | 158.1 |
| 2 | 1 | 7.579 | 8.189 | 302.7 | 289.9 |
| 4 | 3 | 14.319 | 14.090 | 338.4 | 359.6 |
| 8 | 3 | 24.943 | 25.444 | 387.1 | 373.4 |
| 16 | 1 | 44.723 | 45.458 | 315.0 | 381.0 |

Both variants remained below 30 ms through eight concurrent sessions. At sixteen,
baseline reached 44.723 ms and guard 45.458 ms. The threshold failure therefore
exists without HAProxy. In this experiment it is primarily an application-path
queueing/capacity boundary; the guard adds less than one millisecond in the single
sixteen-concurrency pair.

A crucial scope detail is routing: all sessions use the same bearer credential.
Nginx hashes Authorization consistently, so all measured requests are pinned to
one gateway. These results describe one principal pressing one gateway, not the
aggregate capacity of three gateway containers. The earlier four-session test used
the same routing behavior. Database/audit contention and gateway request handling
are not separated by this sweep.

At one and two sessions, the extra proxy hop costs about 1.1 and 0.6 ms P95. At
four sessions the three-pair keepalive comparison was effectively neutral. At
eight sessions, three pairs stayed around 24–26 ms and pair direction varied.
Queueing dominates as concurrency rises; interpreting small A/B differences there
as proxy speedups would be unsupported.

This is a local boundary observation, not production capacity qualification. Only
one pair was run at concurrency 1, 2 and 16; the exact crossing point between 8
and 16 was not searched. The upstream is synthetic, host is WSL2 Docker, clients
are closed-loop, service CPU/memory limits are incomplete, and multiple-principal
load balancing across gateways was not tested. All fixture resources were removed.
