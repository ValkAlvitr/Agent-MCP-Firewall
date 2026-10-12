# HAProxy memory-limit screening

Two explicit cgroup v1 limits were screened. Neither has been promoted into the
generator as a default; the required environment variable remains unresolved.

| Limit | Full-app 100-upload peak range | Proxy-only 128 accepted peak range | Worst observed headroom | failcnt / OOM / restart |
| ---: | ---: | ---: | ---: | --- |
| 192 MiB | 122.84–126.88 MiB | 153.81–155.70 MiB | 36.30 MiB (18.9%) | none |
| 256 MiB | 123.26–126.24 MiB | 153.35–154.25 MiB | 101.75 MiB (39.7%) | none |

Each full-app limit ran three fresh Compose projects with 100 same-source incomplete
1 MiB uploads. Each proxy-only limit ran three rounds of 128 accepted uploads from
two verified source addresses. All incomplete uploads expired without backend
execution; failcnt, OOM and restart counts remained zero; recovery requests passed.

192 MiB is rejected as the next qualification candidate because only about 36 MiB
(19%) remained at the observed proxy peak. 256 MiB retained about 102 MiB (40%) and
is the recommended value for the next, broader qualification round. This is not a
production limit selection. The 128-accepted test excludes gateways/databases, and
the full application accepts only 100 same-source connections because of its IP cap.
Neither test covers worst-case response bodies, reload/certificate rotation, long
soak, host pressure, independent kernel/shared-page attribution or representative
production traffic.

A 256 MiB full-app normal-response probe completed 1,000 requests without errors.
Its P95 was 33.816 ms while routing was skewed 265/524/261 across gateways. This
matches the previously identified hash-skew failure mode. Without a matched 512 MiB
run, it does not show that the lower memory limit caused latency.

Default Compose and dist remain unchanged. Keep `TRACEGUARD_UPLOAD_MEMORY_LIMIT`
mandatory until broader target-host qualification completes.
