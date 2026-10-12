# 256 MiB response-backpressure probe

Three independent proxy-only Docker fixtures placed HAProxy under a 256 MiB cgroup
v1 limit. In each run, 100 same-source clients requested a 4 MiB synthetic response,
used a small socket receive buffer, read only the initial response bytes and then
paused for three seconds before closing.

| Run | HAProxy cumulative peak | Usage after clients closed | failcnt | OOM | Restart |
| ---: | ---: | ---: | ---: | :---: | ---: |
| 1 | 116.68 MiB | 19.41 MiB | 0 | no | 0 |
| 2 | 128.23 MiB | 19.98 MiB | 0 | no | 0 |
| 3 | 104.27 MiB | 16.17 MiB | 0 | no | 0 |

All runs passed without failcnt, OOM or restart. The highest observed peak was
128.23 MiB, leaving 127.77 MiB below the fixture limit.
Usage returned to 16.17–19.98 MiB after clients closed.

This closes one missing direction but is not worst-case response qualification.
Nginx proxy buffering and host/client TCP buffers can absorb response data, so the
HAProxy cgroup peak depends on the whole local buffering path. Clients paused for
only three seconds; arbitrary packet loss or bandwidth restriction was not modeled.
The per-IP cap limited this same-source fixture to 100 connections. Upload occupancy
and response backpressure were not combined, and the candidate does not enforce a
response-size limit. A representative real upstream and network shaping remain
required before selecting 256 MiB for production.

The result supports keeping 256 MiB as the next qualification fixture. All fixture
containers and networks were removed.
