# Upload guard operator gates

This note records the operational checks required before promoting the
experimental candidate. It is a qualification checklist, not a production
deployment recipe.

## Memory and process signals

- Sample the HAProxy cgroup `memory.failcnt`, `memory.usage_in_bytes`, and
  `memory.max_usage_in_bytes`. Any increase in `memory.failcnt` is a degraded
  state even when Docker reports `OOMKilled=false` and the process remains up.
- Alert on a nonzero container restart count. The candidate emits
  `restart: on-failure:3`; after three failed exits, page the operator rather
  than allowing an unattended restart loop.
- A running but unhealthy process is not repaired by `on-failure:3`. An external
  health supervisor must detect failed probes, preserve evidence, and perform a
  bounded replacement with rate limiting.
- Keep the memory limit and buffer size together in the change record. The
  original 2 MiB buffer failed the 256/384 MiB combined fixture; 1.25 MiB passed
  the limited 384 MiB fixture but has not been production-qualified.

## Admission and traffic signals

- Track TLS handshake/connection rejects separately from HTTP 4xx responses.
  Per-source limits and the global connection budget can both reject before the
  application sees a request.
- Track incomplete-upload 408 counts and confirm the upstream request count does
  not rise during that workload. A rising backend count indicates the body
  completeness boundary is not holding.
- Treat fresh-TLS and keepalive latency as separate dashboards. The measured
  candidate overhead was materially higher with fresh connections than with
  reused client connections.
- Track concurrent requests and upstream timeouts per authenticated principal.
  Authorization-based consistent hashing concentrates one principal on one
  gateway; the local fixture produced intermittent HTML 504s at 64 concurrent
  responses for one principal, while two 48-response, two 56-response, two
  60-response and two 62-response trials passed; the next 63-response pair was
  mixed
  single-principal midpoint trials plus two 64-response 16-principal controls
  passed, while repeated single-principal 64-response trials were mixed between
  full success, HTML 504s and client timeouts. Two 2-principal controls passed
  all 64 responses and split traffic across gateways; two 4-principal controls
  also passed with all three gateways active, as did two 8-principal controls.
  These results are evidence for the tested fixture, not an admission threshold;
  define a per-principal limit from production-like repeated trials and measure
  real identity distribution.
  Define a
  per-principal admission limit before promotion.

The gateway candidate now exposes `--max-sessions-per-principal` and rejects a
new session with HTTP 429 plus `Retry-After: 1` once that principal's active
session budget is exhausted. The default candidate value is 32; it is an
implementation default, not a production-approved limit. The budget is counted
by stable `client_id`, so credential rotation cannot bypass it, and DELETE,
expiry and failed-session cleanup release the slot.
The same gateway exposes `/metrics` for hashed-principal active sessions,
admission rejections and upstream timeouts. The route is not published and the
public Nginx configuration forwards only exact `/mcp` requests. The handler now
allows loopback by default and denies other peers; remote scraping requires the
operator to set `TRACEGUARD_GATEWAY_METRICS_ALLOW_CIDRS` to trusted source ranges.
The gateway checks the TCP peer address, not forwarded headers. Because gateway
containers join both `edge` and `private`, the target host must configure only
the monitoring source CIDR and verify that untrusted edge peers receive HTTP
403. Metric labels do not contain raw client IDs or credentials.
Candidate Prometheus rules are stored in
`deploy/upload-guard/prometheus-alerts.yml`. They cover admission rejects,
near-limit principals, upstream timeouts, gateway restarts and failed health
probes, including a missing health-probe series. The rules are intentionally not
wired into default Compose until the scrape target, metric names and alert
ownership are confirmed on the target host.
The candidate rules passed both syntax and trigger validation with the official
Prometheus v3.5.0 image pinned as
`prom/prometheus@sha256:63805ebb8d2b3920190daf1cb14a60871b16fd38bed42b857a3182bc621f4996`:
`promtool check rules deploy/upload-guard/prometheus-alerts.yml` found five
valid rules, and `promtool test rules
deploy/upload-guard/prometheus-alerts.test.yml` passed all six firing scenarios.
This validates the candidate files, not the target host's scrape configuration,
metric availability or alert routing. The target Prometheus operator must still
confirm those before loading the rules. The target host must also verify that
edge-network peers outside the configured allowlist receive HTTP 403. The
restart rule is based on
`changes(container_start_time_seconds)` because that metric is a gauge; the
near-limit rule matches principal gauges against the global quota gauge.

## Provisioning checks

- Verify the certificate/key bundle is outside Git, mode-restricted, and readable
  by the selected HAProxy image UID (the tested image uses UID 99).
- Verify the trusted-hop subnet is unused and that only HAProxy and Nginx join it.
- Verify Nginx trusts PROXY metadata only from the configured HAProxy address.
- Preserve the generated configuration, image digests, cgroup readings and
  cleanup status with each qualification run. Do not store bearer tokens,
  password-bearing URIs, private keys or temporary credential paths.

These checks define the evidence required for a later promotion decision; they
do not select a memory limit or authorize deployment.
