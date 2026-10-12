# Multi-principal P95 and hash-skew boundary

Three valid matched pairs used sixteen temporary principals, sixteen exclusive MCP
sessions/workers and reusable HTTPS connections. Baseline and guard in each pair
used identical deterministic fixture credentials, so Nginx consistent hashing saw
identical Authorization values. Diagnostic Nginx logs recorded actual upstream
addresses; no tokens were saved in evidence. Each variant measured 1,000 calls.

| Pair | Requests observed per gateway | Baseline P95 ms | Guard P95 ms | Difference ms | Baseline req/s | Guard req/s |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 23 | 261 / 329 / 460 | 28.939 | 29.847 | +0.908 | 653.1 | 652.1 |
| 24 | 198 / 394 / 458 | 28.189 | 29.209 | +1.020 | 675.6 | 663.4 |
| 25 | 132 / 395 / 523 | 31.603 | 31.590 | -0.013 | 609.4 | 606.8 |

All 6,000 measured calls succeeded. Median P95 was
28.939 ms baseline and
29.847 ms guard. Median paired guard overhead was
0.908 ms.

The 30 ms target was not stable. Two pairs passed for both variants. In pair 25,
consistent hashing placed 523 of 1,050 logged requests on one gateway; baseline
reached 31.603 ms and guard 31.590 ms. The counts include initialization, warmup
and security probes in addition to the 1,000 measured calls, but are matched within
each pair. This failure exists without HAProxy and correlates with identity-hash
skew. Adding principals increases aggregate throughput only when their hashes are
reasonably distributed; it does not guarantee balance.

Earlier trials 20–22 are excluded from A/B conclusions because each fresh run used
new random tokens, producing different route distributions. One excluded guard
run reached 34.146 ms with a 264/525/261 split; that observation led to fixing the
method. Those JSON files remain as diagnostic history.

The current single-principal design intentionally preserves affinity, but a hot or
unlucky identity can remain pinned to one gateway. Reaching a stable 30 ms target
at sixteen concurrent sessions requires either more per-gateway headroom, a routing
key that spreads safe independent sessions, or admission control below the observed
single-gateway queueing point. Any routing change must preserve session ownership
and identity isolation.

This remains a local synthetic-upstream WSL2 test with only three valid pairs and
incomplete production resource limits. All fixture resources were removed.
