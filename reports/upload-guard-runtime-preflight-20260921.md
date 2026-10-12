# Docker runtime preflight — 2026-09-21

Docker Engine 29.1.3 and Compose 2.40.3 are now available to the workspace user.
Docker Hub pull succeeded through the user-configured daemon proxy.
The previous unavailable-runtime finding is historical.

## Executed checks

- Disposable hello-world with 32 MiB memory/swap ceiling, no network, read-only filesystem, all capabilities dropped and no-new-privileges: exit 0.
- Pulled HAProxy 2.8 Alpine, pinned digest `sha256:e0d1dc5a92d389551a968627602fcd64b038af819b496c9636bbc38a3cf745b4`; binary reports 2.8.28.
- Disposable HAProxy-image shell with 64 MiB memory/swap ceiling and the same restrictions: exit 0. This ran version/counter commands, not the proxy service.
- cgroup v1 reports memory.limit_in_bytes = 67108864, usage = 1925120, peak = 7487488, failcnt = 0, oom_kill = 0.
- Both test containers were automatically removed.

## Limits

The 32/64 MiB limits are smoke fixtures, not candidate sizing recommendations.
Readable counters and the configured limit do not prove enforcement under load or OOM recovery.
Actual HAProxy configuration startup, full Compose startup, network bypass probes,
100/128 uploads, OOM/recovery and matched P95 remain pending.
Prior native experiments used HAProxy 2.8.16; this 2.8.28 image needs behavioral revalidation.
Default Compose and dist were not changed by these checks.
