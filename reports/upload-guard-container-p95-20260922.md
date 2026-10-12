# Container P95 matched comparison

Six matched pairs ran with alternating order. Every run created a fresh full
application Compose project and database set, established four authenticated MCP
sessions, issued one warmup tools/list per session, then measured sequential
tools/list calls. Trials 1–2 used 400 calls per variant; trials 3–6 used 1,000.
Baseline published Nginx directly. Guard published HAProxy and used the dedicated
PROXY-v2 TLS hop to Nginx. The application image, mock upstream, host and request
content were otherwise matched.

| Pair | Requests/variant | Baseline P95 ms | Guard P95 ms | Guard - baseline ms |
| --- | ---: | ---: | ---: | ---: |
| 1 | 400 | 7.777 | 8.726 | +0.949 |
| 2 | 400 | 7.805 | 8.664 | +0.859 |
| 3 | 1000 | 7.551 | 8.434 | +0.882 |
| 4 | 1000 | 7.680 | 8.675 | +0.996 |
| 5 | 1000 | 7.581 | 8.612 | +1.031 |
| 6 | 1000 | 7.569 | 8.543 | +0.975 |

All 9,600 measured requests succeeded. Every run remained
below 30 ms. Median run P95 was 7.630 ms baseline and
8.638 ms guard. Median paired overhead was
0.962 ms; all six pair differences were positive. Relative
to the low local baseline, median run P95 increased 13.20%.
The practical observation is approximately one millisecond of additional tail
latency for the extra TLS proxy hop in this test shape.

This does not qualify production P95. Requests are sequential and open a fresh TLS
connection each time; concurrent capacity, saturation behavior, bounded client
keepalive and representative upstream work are absent. Fresh startup/database and
WSL2 scheduling effects remain. HAProxy used the 512 MiB fixture cap while other
services do not yet have final production resource limits. Six pairs are too few
for a strong distributional claim, and no confidence interval is reported.

The 30 ms threshold passed consistently for this local fixture, but cannot be
transferred to production. The guard overhead is consistent enough here that it
should be included in capacity planning rather than treated as zero.

All projects, volumes and temporary credentials were removed. Base Compose and
dist remain unchanged. Structured evidence links the twelve per-run JSON reports.
