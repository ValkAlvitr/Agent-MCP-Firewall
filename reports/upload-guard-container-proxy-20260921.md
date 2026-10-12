# Upload guard: first real container probe

Generated HAProxy/Nginx configurations ran in isolated Docker containers with a synthetic Nginx backend. This is a proxy test, not the full authenticated PostgreSQL application deployment.

- Only HAProxy published a random loopback host port in the effective fixture Compose.
- Both proxy images are pinned by digest in the JSON evidence.
- HAProxy image runs as UID 99. A temporary 0600 PEM bundle was assigned to that UID using a disposable root helper. Production certificate provisioning must likewise permit the image user to read the key without making it public.
- Valid TLS and complete 1 MiB POST returned 200.
- Spoofed X-Real-IP / X-Forwarded-For values were absent from the backend-observed source value.
- A backend peer on edge/private could not connect to 172.30.254.3:8443.
- 100 concurrent incomplete uploads (1 MiB minus one byte) returned 408 in 10.007–10.356 seconds including client connection setup; backend logs did not grow during these requests.
- Recovery request returned 200.
- HAProxy cgroup v1 peak: 122.78 MiB; after recovery: 15.93 MiB; failcnt and oom_kill remained zero.
- Disposable containers/networks were removed; temporary certificates were deleted.

The 512 MiB limit was a test fixture, not a qualified production limit. These measurements cover the HAProxy cgroup, not clients, Nginx, database or the entire host. They do not establish worst-case allocation or OOM/restart behavior. The cgroup peak includes charges attributed by the host's v1 memory controller; no independent shared-page/kernel-memory attribution was performed.

Still pending: repeated 128-connection multi-source occupancy, deliberate OOM/recovery on a disposable service, full application Compose with authentication/database, direct gateway bypass checks, and matched P95 under final limits. Default Compose and dist remain unchanged by this probe.

Evidence: [JSON](upload-guard-container-proxy-20260921.json). Reproduce with `python reports/container-boundary-diagnostic/runtime_proxy.py` after pulling the two image tags/digests used by the script. The fixed trusted-hop subnet must be free.
