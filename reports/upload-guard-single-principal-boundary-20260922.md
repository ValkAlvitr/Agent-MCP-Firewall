# Single-principal 30 ms boundary

All sessions in this experiment used one bearer credential. Nginx consistent hash
therefore pinned them to one gateway. Clients used bounded HTTPS keepalive and each
worker exclusively owned one logical MCP session. Every run measured 1,000 calls;
all calls succeeded.

| Concurrent sessions | Matched pairs | Baseline median P95 ms | All baseline runs <30 | Guard median P95 ms | All guard runs <30 |
| ---: | ---: | ---: | :---: | ---: | :---: |
| 8 | 3 | 24.943 | yes | 25.444 | yes |
| 9 | 3 | 28.018 | yes | 27.836 | yes |
| 10 | 1 | 31.210 | no | 31.164 | no |
| 12 | 1 | 38.557 | no | 34.460 | no |
| 14 | 1 | 48.033 | no | 45.106 | no |
| 16 | 1 | 44.723 | no | 45.458 | no |

Nine concurrent sessions were the highest observed passing point: three matched
pairs stayed below 30 ms for both variants. At ten, the single matched pair failed
for both baseline (31.210 ms) and guard (31.164 ms). P95 increased further at 12,
14 and 16. This narrows the local crossing to between 9 and 10 sessions for the
current workload and host.

This is not a production concurrency limit. Nine has less than 3 ms tail margin,
only three pairs were run there, and ten or higher has only one pair per level.
The fixture uses a synthetic upstream, closed-loop WSL2 clients, fresh services,
no CPU quotas and incomplete final memory limits. Production workload variance
can move the boundary below nine.

No admission control was added. The available edge controls count connections or
source IPs, which are not equivalent to active sessions for authenticated clients
using keepalive. A per-credential limiter must avoid storing raw bearer tokens,
must not break multiple valid connections, and needs explicit overload semantics
(429/503, retry guidance and session cleanup). Those properties require a separate
design and test; choosing an observed value as a hard cap now would be premature.

For current planning, use eight as the last level with prior three-pair evidence
and more margin than nine, while treating it solely as a test-derived capacity
signal. All fixture resources were removed; default Compose and dist are unchanged.
