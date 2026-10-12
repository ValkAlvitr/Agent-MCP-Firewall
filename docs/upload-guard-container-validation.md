# Upload guard: container qualification boundary

Docker Engine 29.1.3 / Compose 2.40.3 and cgroup v1 are now available. The previous
unavailable-runtime audit describes a historical environment. Proxy-only Docker
fixtures have verified generated proxy startup, selected network boundaries,
100/128 incomplete uploads and explicit/automatic recovery after intentional OOM.
The automatic recovery candidate uses `restart: on-failure:3`; three isolated
trials passed, including one using the generated policy directly.

These are synthetic-backend tests, not full application qualification. Gateway
authentication, PostgreSQL/audit consistency, final sizing, sustained failure,
retry exhaustion and matched P95 remain pending. Read
reports/upload-guard-container-resources-20260921.md and
reports/upload-guard-auto-recovery-20260921.md for scope and evidence.

The historical static audit can be repeated with
`python reports/container-boundary-diagnostic/run.py`; it audits the base Compose,
not the experimental candidate, and does not perform runtime reachability tests.

Current static findings:

- Only reverse-proxy publishes host ports; no service uses host network mode.
- The private network is internal, but gateways and the backend proxy also join
  edge. Members of shared networks may contact each other's listening ports.
- No service declares a container memory limit. Prior process RSS measurements
  do not establish a cgroup memory cap or safe restart behavior.
- HAProxy remains an isolated candidate and is absent from the default Compose.

Adding a public HAProxy service alone is insufficient. A candidate deployment
must remove Nginx's host port publication, use a dedicated private HAProxy-to-Nginx
hop, and make PROXY protocol mandatory only on that trusted listener. Nginx should
trust only the guard's address/subnet on this dedicated hop. It must not trust all
RFC1918 ranges or arbitrary forwarded headers. Unrelated backend containers must
not join the trusted hop. Host administrators and Docker-daemon operators remain
outside the container isolation threat model.

A separate Nginx-to-gateway ingress network is needed if backend peers must not
reach gateway ingress directly. Simply deleting edge from all gateways can break
the configured host/external MCP endpoint; egress requirements must be retained
through an explicitly constrained path. A network name or `internal: true` does
not impose service-port ACLs within that network. Keep gateway authentication even
when changing network topology. No untested topology rewrite is applied here.

A Docker-capable isolated host must complete these concrete checks before promotion:

| Check | Required evidence |
| --- | --- |
| Effective Compose | Render the exact candidate files; ensure only HAProxy publishes ingress, no inherited Nginx ports remain, and no host mode appears. Protect rendered output because interpolation can contain credentials. |
| Public route | Trusted TLS through HAProxy succeeds; the old Nginx host port and gateway ports have no unintended host publication. |
| Peer bypass | From an untrusted backend-network container, direct Nginx trusted-hop and gateway-ingress connections fail; authorized private hops still work. |
| Source authenticity | PROXY metadata is accepted only from the guard; spoofed forwarded headers and untrusted direct clients cannot change quota identities. |
| Budget behavior | Repeat 100 same-source and 128 multi-source upload occupancies with natural 10-second expiry; check counters, recovery, no incomplete backend execution and ordinary request success. |
| Memory | Capture cgroup usage/peak and OOM counters for each service and the host, across repeated occupancy and response traffic; state whether shared pages and kernel memory are included. |
| Failure recovery | On an isolated disposable service, deliberately exercise the chosen cgroup limit, observe restart/recovery and audit fail-closed behavior; do not trigger OOM on shared databases. |
| Latency | Repeat matched baseline/candidate load under the final resource limits. No claim of stable 30 ms from one smoke run. |

Do not infer a 256 MiB HAProxy limit from the measured approximately 204.7 MiB RSS
peak. That sample excluded kernel/client/container overhead, was not a cgroup
measurement, and did not exercise all allocation patterns. The memory cap remains
undecided until the above evidence exists. `ulimit -v` is not an equivalent
substitute for container memory control.

The next steps use the now-available Docker runtime to qualify the full application
and remaining network/recovery boundaries; the proxy-only fixture is insufficient. The default deployment and dist
archive are unchanged by this audit.

[Static audit](../reports/container-boundary-audit-20260921.json) ·
[Full-chain process measurements](../reports/absolute-upload-full-chain-resources-20260921.md)
