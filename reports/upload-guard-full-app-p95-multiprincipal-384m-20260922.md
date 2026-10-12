# Full application multi-principal P95 comparison

This matched local run used 16 deterministic principals, four keepalive lanes
and 1,000 `tools/list` requests per variant. The guard used a temporary 1.25 MiB
HAProxy buffer and a 384 MiB memory fixture. Both variants completed with zero
errors.

| Variant | P95 | Median | Throughput | Route counts |
| --- | ---: | ---: | ---: | --- |
| Baseline | 8.252 ms | 6.481 ms | 535.9 req/s | 253 / 507 / 254 |
| Guard | 8.446 ms | 6.670 ms | 539.9 req/s | 253 / 254 / 507 |

The guard P95 was 0.194 ms higher in this matched trial. The route count shapes
were identical even though container IPs differed between fresh Compose projects,
so the identity hash placement was matched for this comparison. This is local
candidate evidence, not production P95 qualification.

Evidence: `upload-guard-full-app-p95-baseline-10-20260922.json` and
`upload-guard-full-app-p95-guard-10-20260922.json`.
