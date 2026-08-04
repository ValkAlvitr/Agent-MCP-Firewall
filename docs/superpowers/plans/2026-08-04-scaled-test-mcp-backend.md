# Scaled Test MCP Backend Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Scale the real test filesystem MCP backend behind a private Compose proxy so the Phase 6 TLS gateway path can be prequalified at 50 sessions and 200 RPS.

**Architecture:** Existing host port 8089 remains in service. Two equivalent filesystem MCP processes listen on 8090 and 8091, and a private Nginx service round-robins all three. Gateways use the private service as their configured backend; the public TLS proxy remains the only published Compose entrypoint.

**Tech Stack:** Docker Compose, Nginx 1.27 Alpine, Node `@agent-infra/mcp-server-filesystem`, Python `unittest`, and `loadtest/run_capacity.py`.

---

### Task 1: Define And Test The Private Proxy

**Files:**
- Create: `deploy/nginx/mcp-backend.conf`
- Modify: `tests/test_compose_product.py`

- [ ] **Step 1: Write the failing test**

Add this test method:

```python
def test_private_backend_proxy_scales_real_host_mcp_replicas(self):
    proxy = Path("deploy/nginx/mcp-backend.conf").read_text(encoding="utf-8")
    for port in (8089, 8090, 8091):
        self.assertIn(f"server host.docker.internal:{port};", proxy)
    self.assertIn("location = /mcp", proxy)
    self.assertIn("proxy_pass http://test_mcp_backends/mcp;", proxy)
    self.assertIn("location = /health", proxy)
```

- [ ] **Step 2: Verify red**

Run `python3 -m unittest tests.test_compose_product.ComposeProductTests.test_private_backend_proxy_scales_real_host_mcp_replicas -v`.

Expected: `ERROR` because the proxy configuration does not exist.

- [ ] **Step 3: Implement the smallest proxy configuration**

Create `deploy/nginx/mcp-backend.conf`:

```nginx
events {}
http {
  proxy_connect_timeout 5s;
  proxy_read_timeout 60s;
  proxy_send_timeout 60s;
  upstream test_mcp_backends {
    server host.docker.internal:8089;
    server host.docker.internal:8090;
    server host.docker.internal:8091;
  }
  server {
    listen 8089;
    location = /health { add_header Content-Type application/json; return 200 '{"ok":true}'; }
    location = /mcp {
      proxy_http_version 1.1;
      proxy_set_header Connection "";
      proxy_set_header Host $host;
      proxy_buffering off;
      proxy_pass http://test_mcp_backends/mcp;
    }
  }
}
```

- [ ] **Step 4: Verify green and commit**

Run `python3 -m unittest tests.test_compose_product.ComposeProductTests.test_private_backend_proxy_scales_real_host_mcp_replicas -v` and expect `OK`.

Run `git add deploy/nginx/mcp-backend.conf tests/test_compose_product.py && git commit -m "feat: add private test MCP backend proxy"`.

### Task 2: Attach The Proxy To The Compose Topology

**Files:**
- Modify: `docker-compose.yml`
- Modify: `tests/test_compose_product.py`


- [ ] **Step 1: Write the failing Compose topology test**

Add this separate test:

```python
def test_private_backend_proxy_is_unpublished_and_required_by_gateways(self):
    compose = Path("docker-compose.yml").read_text(encoding="utf-8")
    block = re.search(r"^  mcp-backend-proxy:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)", compose, re.MULTILINE | re.DOTALL).group(1)
    self.assertIn("nginx:1.27-alpine", block)
    self.assertIn("networks: [private]", block)
    self.assertIn("host.docker.internal:host-gateway", block)
    self.assertNotIn("ports:", block)
    for gateway in ("traceguard-gateway-1", "traceguard-gateway-2", "traceguard-gateway-3"):
        gateway_block = re.search(rf"^  {gateway}:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)", compose, re.MULTILINE | re.DOTALL).group(1)
        self.assertIn("mcp-backend-proxy:\n        condition: service_healthy", gateway_block)
```

- [ ] **Step 2: Verify red**

Run `python3 -m unittest tests.test_compose_product.ComposeProductTests.test_private_backend_proxy_is_unpublished_and_required_by_gateways -v`.

Expected: `FAIL` because no Gateway depends on the proxy.

- [ ] **Step 3: Add the private service and dependencies**

Insert this service after `reverse-proxy`:

```yaml
  mcp-backend-proxy:
    image: nginx:1.27-alpine
    extra_hosts:
      - "host.docker.internal:host-gateway"
    volumes:
      - ./deploy/nginx/mcp-backend.conf:/etc/nginx/nginx.conf:ro
    networks: [private]
    read_only: true
    tmpfs: [/var/cache/nginx, /var/run]
    healthcheck:
      test: ["CMD-SHELL", "wget -q -O - http://127.0.0.1:8089/health | grep -q '\"ok\":true'"]
      interval: 5s
      timeout: 3s
      retries: 5
```

Add the following under `depends_on` for each Gateway service:

```yaml
      mcp-backend-proxy:
        condition: service_healthy
```

- [ ] **Step 4: Verify green and commit**

Run `python3 -m unittest tests.test_compose_product -v && git diff --check` and expect all tests `OK` with no diff-check output.

Run `git add docker-compose.yml tests/test_compose_product.py && git commit -m "feat: route qualification gateways through private MCP proxy"`.

### Task 3: Add Test Backend Replica Lifecycle

**Files:**
- Create: `deploy/start-test-mcp-backend-replicas.sh`
- Modify: `tests/test_compose_product.py`

- [ ] **Step 1: Write the failing operator-script test**

Add:

```python
def test_test_backend_replica_script_uses_unprivileged_owner_and_fixed_ports(self):
    script = Path("deploy/start-test-mcp-backend-replicas.sh").read_text(encoding="utf-8")
    self.assertIn("sudo -iu mcp-fs-user", script)
    self.assertIn("mcp-server-filesystem", script)
    self.assertIn("--port 8090", script)
    self.assertIn("--port 8091", script)
    self.assertIn("--allowed-directories /srv/mcp-allowed-files", script)
```

- [ ] **Step 2: Verify red**

Run `python3 -m unittest tests.test_compose_product.ComposeProductTests.test_test_backend_replica_script_uses_unprivileged_owner_and_fixed_ports -v`.

Expected: `ERROR` because the launcher does not exist.

- [ ] **Step 3: Implement the idempotent launcher**

Create `deploy/start-test-mcp-backend-replicas.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail
for port in 8090 8091; do
  if ss -ltn "sport = :${port}" | grep -q LISTEN; then continue; fi
  sudo -iu mcp-fs-user -- sh -lc "nohup npm exec @agent-infra/mcp-server-filesystem --host 0.0.0.0 --port ${port} --allowed-directories /srv/mcp-allowed-files >/var/tmp/traceguard-mcp-filesystem-${port}.log 2>&1 &"
done
```

Run `chmod 0755 deploy/start-test-mcp-backend-replicas.sh`.

- [ ] **Step 4: Verify green and commit**

Run `python3 -m unittest tests.test_compose_product.ComposeProductTests.test_test_backend_replica_script_uses_unprivileged_owner_and_fixed_ports -v` and expect `OK`.

Run `git add deploy/start-test-mcp-backend-replicas.sh tests/test_compose_product.py && git commit -m "test: add filesystem MCP backend replica launcher"`.

### Task 4: Recreate The Isolated Qualification Stack

**Files:**
- Generate: `reports/gateway-capacity-requalification-scaled-preflight.json`

- [ ] **Step 1: Start and prove the three test backend listeners**

Run `deploy/start-test-mcp-backend-replicas.sh && ss -ltn | rg ':8089|:8090|:8091'`.

For every port in `8089 8090 8091`, send the existing JSON-RPC `tools/call` for `list_allowed_directories` with `content-type: application/json`, `accept: application/json, text/event-stream`, and `mcp-protocol-version: 2025-06-18`.

Expected: all three responses are JSON-RPC success and include `/srv/mcp-allowed-files`.

- [ ] **Step 2: Recreate only `traceguard-requal` with the private endpoint**

Derive the bootstrap values from `~/bootstrap_admin.md` without printing them. Set `TRACEGUARD_MCP_BACKEND_ENDPOINT=http://mcp-backend-proxy:8089/mcp`, preserve both password-file variables, and run `docker compose -p traceguard-requal up -d --build --force-recreate`.

Run `docker compose -p traceguard-requal ps` and `curl -kfsS https://127.0.0.1:8443/api/health`.

Expected: all health checks are healthy, including the private proxy, and TLS health returns `ok: true`.

- [ ] **Step 3: Run the preflight gate**

Run `loadtest/run_capacity.py` against `https://127.0.0.1:8443` with `--insecure --sessions 50 --rps 200 --warmup-seconds 30 --duration-seconds 120 --out reports/gateway-capacity-requalification-scaled-preflight.json` and the existing capacity credentials supplied only as environment variables.

Expected: all four report criteria are true. Otherwise retain the report and stop before formal qualification.

### Task 5: Formal Requalification And Rollback

**Files:**
- Generate: `reports/gateway-capacity-requalification-scaled.json`
- Generate: `reports/gateway-capacity-requalification-scaled-outbox-drain.json`

- [ ] **Step 1: Execute only after a passing preflight**

Run `loadtest/run_capacity.py` against the TLS endpoint with `--insecure --sessions 50 --rps 200 --warmup-seconds 120 --duration-seconds 900 --out reports/gateway-capacity-requalification-scaled.json`.

Expected: 180,000 planned requests and every latency, error, and RPS criterion true.

- [ ] **Step 2: Inspect durable outcome**

Use `jq` to inspect configuration, measurement, results, criteria, and resource fields. Query `worker_jobs` in `traceguard-requal` PostgreSQL and record the inspected report SHA-256, UTC time, command, and observed job counts in `reports/gateway-capacity-requalification-scaled-outbox-drain.json`.

Expected: no pending, running, or dead-letter gateway trace jobs after drain.

- [ ] **Step 3: Commit only a passing evidence set**

Run `git add reports/gateway-capacity-requalification-scaled.json reports/gateway-capacity-requalification-scaled-outbox-drain.json reports/phase6-qualification-status.json docs/handoff_record.md && git commit -m "test: record scaled MCP backend requalification"`.

- [ ] **Step 4: Roll back if needed**

Stop only the added `mcp-fs-user` processes matching ports 8090 and 8091. Recreate `traceguard-requal` with `TRACEGUARD_MCP_BACKEND_ENDPOINT=http://host.docker.internal:8089/mcp`, then verify `curl -kfsS https://127.0.0.1:8443/api/health` returns `ok: true`.
