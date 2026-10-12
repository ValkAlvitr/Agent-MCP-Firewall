# Full application fresh-TLS P95 comparison

This matched local run used four concurrent lanes and 1,000 requests per
variant. Every request opened a new client TLS connection. The guard used a
temporary 1.25 MiB buffer and a 384 MiB memory fixture; both variants completed
with zero errors.

| Variant | Three-trial P95 median |
| --- | ---: |
| Baseline | 14.087 ms |
| Guard | 17.876 ms |

Across three matched fresh-TLS trials, the baseline P95 median was 14.087 ms and
the guard P95 median was 17.876 ms. The paired differences were 2.738, 3.416 and
4.474 ms, with a median of 3.416 ms. This confirms that connection establishment
changes the observed overhead relative to keepalive. All six runs had zero errors;
the result remains local candidate evidence, not production P95 qualification.

| Trial | Baseline P95 | Guard P95 | Guard - baseline |
| ---: | ---: | ---: | ---: |
| 1 | 14.087 ms | 16.825 ms | +2.738 ms |
| 2 | 14.460 ms | 17.876 ms | +3.416 ms |
| 3 | 13.720 ms | 18.194 ms | +4.474 ms |

Evidence: `upload-guard-full-app-p95-baseline-{2,3}-20260922.json`,
`upload-guard-full-app-p95-guard-{2,3}-20260922.json`, and the independently
retained fresh trial 1 files.
