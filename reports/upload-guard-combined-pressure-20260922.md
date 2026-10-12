# Combined upload/response pressure

The previous one-direction tests did not cover simultaneous ingress and egress
buffering. This fixture held 64 incomplete 1 MiB uploads and 64 slow-reading 4 MiB
responses concurrently, using two verified source addresses and 128 total HAProxy
connections. All upload clients eventually returned 408.

| Limit | Peak cgroup MiB | Allocation failcnt | OOM/restart | Result |
| ---: | ---: | ---: | --- | --- |
| 256 MiB, 1.25 MiB buffer | 256.00 | 5101 | no / 0 | **failed** |
| 384 MiB, 1.25 MiB buffer | 324.09–343.45 | 0 | no / 0 | passed, four valid trials |
| 256 MiB | 256.00 | 11573 | no / 0 | **failed** |
| 384 MiB | 384.00 | 6683 | no / 0 | **failed** |
| 512 MiB | 444.23 | 0 | no / 0 | passed fixture |

At 256 and 384 MiB the cgroup reached its exact limit and recorded thousands of
allocation failures while the HAProxy process remained running. The smaller 1.25
MiB buffer reduced the observed failcnt in the 256 MiB fixture but did not clear
the limit or the failure condition. At 384 MiB it passed four valid repeated trials,
with peaks between 324.09 and 343.45 MiB and no failcnt. Four later attempts failed
while Compose was starting and are retained as environment failures, not proxy
results. Treating only
OOMKilled/restart as failure would miss this degraded state. At 512 MiB the peak
was 444.23 MiB, leaving
67.77 MiB (about 13%) and zero
failcnt. Usage returned to 18.75 MiB
after clients closed.

This is a decisive reason to defer memory-limit selection. The 512 MiB value is a
fixture result, not a production recommendation. The large jump from one-direction
peaks to combined pressure reflects simultaneous proxy buffering and should trigger
a design review of per-connection buffer budgets, response size/backpressure and a
combined admission controller. Raising the limit alone may mask unbounded cost.

The process remained running in all three cases, so this test does not exercise
OOM restart. It does establish that cgroup `failcnt` must be part of acceptance.
No default Compose or dist change was made; all fixture resources were removed.
