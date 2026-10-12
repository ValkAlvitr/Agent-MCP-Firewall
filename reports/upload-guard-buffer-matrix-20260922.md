# Temporary HAProxy buffer matrix

A disposable copy of the candidate configuration changed only `tune.bufsize`; the
production candidate file was not modified. The fixture held 64 incomplete uploads
and 64 slow 4 MiB responses concurrently. Each run used a 512 or 384 MiB cgroup.

| Buffer | Limit | Peak | failcnt | Restart | Upload result |
| ---: | ---: | ---: | ---: | ---: | --- |
| 1.00 MiB | 512m | 217.50 MiB | 0 | None | {'HTTP/1.1 400 Bad request': 64} |
| 1.25 MiB | 384m | 330.57 MiB | 0 | 0 | {'HTTP/1.1 408 Request Time-out': 64} |
| 1.25 MiB | 512m | 332.68 MiB | 0 | 0 | {'HTTP/1.1 408 Request Time-out': 64} |
| 1.50 MiB | 384m | 374.96 MiB | 0 | 0 | {'HTTP/1.1 408 Request Time-out': 64} |
| 1.50 MiB | 512m | 373.21 MiB | 0 | 0 | {'HTTP/1.1 408 Request Time-out': 64} |

The 1 MiB buffer rejected the 1 MiB body fixture with HTTP 400 because the body plus
headers/protocol overhead cannot fit. It is not a valid configuration for this
contract. 1.25 MiB and 1.5 MiB returned 64 HTTP 408 responses with zero failcnt and
zero restarts at both tested limits. At 384 MiB, 1.25 MiB left about 53 MiB and 1.5
MiB left about 9 MiB, so 1.25 MiB is the only one with useful observed headroom in
this narrow fixture.

This is not a production recommendation. It is one proxy-only round per cell,
uses synthetic 4 MiB responses and does not include real application services,
long soak, host pressure, reloads or representative body/header distributions.
Before considering 1.25 MiB, define the exact maximum body/header contract and repeat
with full-stack readiness, failcnt, lifecycle events and recovery. No default Compose
or dist changes were made.
