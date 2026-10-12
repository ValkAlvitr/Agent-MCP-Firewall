# Full application candidate P95 comparison

This matched local run used the isolated full application, four established
client keepalive sessions and 1,000 `tools/list` requests per variant. The guard
used a temporary 1.25 MiB HAProxy buffer and a 384 MiB memory fixture. Both
variants completed with zero request errors.

| Variant | Three-trial P95 median | Client mode |
| --- | ---: | --- |
| Baseline | 13.649 ms | keepalive |
| Guard | 13.085 ms | keepalive |

Three matched trials with independently retained JSON evidence reported baseline
P95 values of 13.649, 13.562 and 13.918 ms, and guard values of 13.030, 13.370
and 13.085 ms. Across these pairs, the baseline P95 median was 13.649 ms, the
guard P95 median was 13.085 ms, and the paired difference median was -0.620 ms.
All six runs had zero errors. This is local candidate evidence, not
production P95 qualification; representative identity distribution, CPU limits
and an explicit service target remain required.

Trial evidence:

| Trial | Baseline P95 | Guard P95 | Guard - baseline |
| ---: | ---: | ---: | ---: |
| 2 | 13.649 ms | 13.030 ms | -0.620 ms |
| 3 | 13.562 ms | 13.370 ms | -0.192 ms |
| 4 | 13.918 ms | 13.085 ms | -0.833 ms |

Evidence: `upload-guard-full-app-p95-baseline-{2,3,4}-20260922.json` and
`upload-guard-full-app-p95-guard-{2,3,4}-20260922.json`.
