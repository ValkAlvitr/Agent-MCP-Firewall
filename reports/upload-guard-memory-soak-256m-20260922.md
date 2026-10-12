# 256 MiB repeated upload occupancy

One disposable HAProxy container completed ten consecutive rounds under a 256 MiB
cgroup v1 limit. Every round opened 128 accepted incomplete 1 MiB uploads from two
verified source addresses and waited for the natural absolute body deadline.

- 1,280/1,280 requests returned 408 in 10.005–10.177 seconds.
- Incomplete requests did not reach the synthetic backend.
- Occupied usage stayed between 149.69 and 150.13 MiB.
- Post-round usage stayed between 17.41 and 18.00 MiB.
- Cumulative peak rose from 153.21 to 155.45 MiB, leaving 100.55 MiB under the fixture limit.
- failcnt remained zero; no OOM or restart occurred; every recovery request returned 200.

There is no observed post-round baseline growth across these ten rounds. The
cumulative peak increased slightly at round eight and then held. This finite run
does not prove leak absence or production headroom: it represents only about 100
seconds of occupied time, a proxy-only synthetic backend, no response backpressure,
no reload/certificate rotation, no host pressure and no independent decomposition
of cgroup v1 kernel/shared-page charges.

The result supports retaining 256 MiB as the next qualification fixture. It does
not select a production limit. The container and networks were removed.
