# Gateway Horizontal Capacity Qualification Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Qualify the TLS MCP Gateway at 50 logical sessions and 200 RPS with three Gateway replicas and synchronous PostgreSQL audit persistence.

**Architecture:** Compose runs three named stateless Gateway services. Nginx uses an explicit round-robin upstream for `/mcp` without an upstream keepalive pool. The new runner schedules real MCP calls across stable logical sessions and accounts for every dropped, failed, or late call as an error.

**Tech Stack:** Python 3 standard library, unittest, Docker Compose, Nginx 1.27, PostgreSQL 16, TLS HTTP, JSON-RPC MCP.

---

### Task 1: Explicit Nginx Gateway Routing

**Files:**
- Modify: `tests/test_compose_product.py`
- Modify: `deploy/nginx/traceguard.conf`

- [ ] **Step 1: Write the failing routing contract**

Add this test:

```python
def test_mcp_proxy_uses_dynamic_docker_resolution_without_keepalive(self):
    proxy = Path("deploy/nginx/traceguard.conf").read_text(encoding="utf-8")
    self.assertIn("upstream traceguard_gateways", proxy)
    for gateway in ("traceguard-gateway-1", "traceguard-gateway-2", "traceguard-gateway-3"):
        self.assertIn(f"server {gateway}:8080;", proxy)
    self.assertIn("proxy_pass http://traceguard_gateways/mcp;", proxy)
    self.assertNotIn("keepalive", proxy)
    self.assertNotIn("proxy_http_version 1.1", proxy)
```

- [ ] **Step 2: Verify the test fails**

Run: `python3 -m unittest tests.test_compose_product.ComposeProductTests.test_mcp_proxy_uses_dynamic_docker_resolution_without_keepalive -v`

Expected: FAIL because the named round-robin upstream is absent.

- [ ] **Step 3: Implement dynamic routing**

Add this upstream before the server block, and replace the fixed `/mcp` upstream:

```nginx
upstream traceguard_gateways {
  server traceguard-gateway-1:8080;
  server traceguard-gateway-2:8080;
  server traceguard-gateway-3:8080;
}

location = /mcp {
  proxy_pass http://traceguard_gateways/mcp;
  proxy_set_header Host $host;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Real-IP $remote_addr;
}
```

Do not add `keepalive` or `proxy_http_version 1.1`.

- [ ] **Step 4: Run the Compose tests**

Run: `python3 -m unittest tests.test_compose_product -v`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add deploy/nginx/traceguard.conf tests/test_compose_product.py
git commit -m "feat: route MCP requests across gateway replicas"
```

### Task 2: Qualification-Grade Capacity Runner

**Files:**
- Create: `loadtest/__init__.py`
- Create: `loadtest/run_capacity.py`
- Create: `tests/test_capacity_tools.py`

- [ ] **Step 1: Write failing pure scheduler tests**

```python
import unittest
from loadtest.run_capacity import build_logical_sessions, classify_measurement

class CapacityToolTests(unittest.TestCase):
    def test_logical_sessions_are_stable_and_evenly_selected(self):
        sessions = build_logical_sessions(seed=20260730, count=50)
        self.assertEqual(len(sessions), 50)
        self.assertEqual(len(set(sessions)), 50)
        self.assertEqual([sessions[index % 50] for index in range(100)], sessions * 2)

    def test_late_and_dropped_calls_are_errors(self):
        result = classify_measurement(
            planned=10, status_errors=1, dropped=2, completed_by_deadline=8,
        )
        self.assertEqual(result["errors"], 3)
        self.assertEqual(result["error_rate"], 0.3)
```

- [ ] **Step 2: Verify the tests fail**

Run: `python3 -m unittest tests.test_capacity_tools -v`

Expected: FAIL with `ModuleNotFoundError`.

- [ ] **Step 3: Implement the runner**

Create an empty `loadtest/__init__.py`. In `loadtest/run_capacity.py`, implement:

```python
def build_logical_sessions(*, seed: int, count: int) -> list[str]:
    if count < 1:
        raise ValueError("count must be positive")
    return [f"capacity-{seed}-{index:03d}" for index in range(count)]

def classify_measurement(*, planned: int, status_errors: int, dropped: int, completed_by_deadline: int) -> dict[str, float | int]:
    errors = status_errors + dropped + max(0, planned - dropped - completed_by_deadline)
    return {"errors": errors, "error_rate": errors / planned if planned else 0.0}
```

Use bounded worker submission with a default in-flight limit equal to the session count. Select session `sessions[sequence % len(sessions)]`; schedule warm-up and measurement with the same concurrency; measure from planned send time; write `gateway_capacity_eval.v4` with phase counts, achieved RPS, latency summary, criteria, host metrics, and `worker_backlog_status: "not_instrumented"`. POST `tools/call/list_allowed_directories` to the TLS `/mcp` path using per-worker keep-alive connections. Health-check `/api/health` before load.

- [ ] **Step 4: Run scheduler tests**

Run: `python3 -m unittest tests.test_capacity_tools -v`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add loadtest tests/test_capacity_tools.py
git commit -m "feat: add qualification-grade gateway capacity runner"
```

### Task 3: Document And Test Three-Replica Operation

**Files:**
- Modify: `tests/test_compose_product.py`
- Modify: `docs/productization-handoff.md`

- [ ] **Step 1: Write the failing documentation contract**

```python
def test_handoff_documents_three_gateway_replica_qualification_topology(self):
    handoff = Path("docs/productization-handoff.md").read_text(encoding="utf-8")
    self.assertIn("traceguard-gateway-1", handoff)
    self.assertIn("gateway_capacity_eval.v4", handoff)
```

- [ ] **Step 2: Verify the test fails**

Run: `python3 -m unittest tests.test_compose_product.ComposeProductTests.test_handoff_documents_three_gateway_replica_qualification_topology -v`

Expected: FAIL because the qualification topology is absent.

- [ ] **Step 3: Document secure invocation**

Append this operational instruction:

~~~~markdown
## Phase 6 Gateway Capacity Topology

With protected Compose variables already supplied by the operator, start the
qualification topology from the productization worktree:

```bash
docker compose -p traceguard-phase6 up -d --build
```

Verify three healthy Gateway containers with `docker compose -p traceguard-phase6 ps`.
Final evidence uses `gateway_capacity_eval.v4`; historical v2 reports are not
substitutes.
~~~~

- [ ] **Step 4: Run all Compose tests**

Run: `python3 -m unittest tests.test_compose_product -v`

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add docs/productization-handoff.md tests/test_compose_product.py
git commit -m "docs: record three-gateway qualification topology"
```

### Task 4: Deploy And Prove The Short Gate

**Files:**
- Create: `reports/gateway-capacity-smoke-compose-3gateway.json`
- Create: `reports/gateway-capacity-preflight-200rps.json`

- [ ] **Step 1: Run focused regression tests**

```bash
python3 -m unittest tests.test_gateway_http tests.test_postgres_store_unit tests.test_cli_store_factory tests.test_capacity_tools tests.test_compose_product -v
```

Expected: PASS.

- [ ] **Step 2: Start exactly three replicas**

Read protected bootstrap fields without displaying them, set the existing four Compose variables, then run:

```bash
docker compose -p traceguard-phase6 up -d --build --scale traceguard-gateway=3
docker compose -p traceguard-phase6 ps
```

Expected: three named healthy Gateway containers; only port `9443` is published.

- [ ] **Step 3: Run the TLS smoke**

```bash
python3 loadtest/run_capacity.py --base-url https://127.0.0.1:9443 --insecure --sessions 50 --rps 20 --warmup-seconds 10 --duration-seconds 30 --out reports/gateway-capacity-smoke-compose-3gateway.json
```

Expected: no dropped or late calls; all latency and error gates pass.

- [ ] **Step 4: Run the 200 RPS preflight**

```bash
python3 loadtest/run_capacity.py --base-url https://127.0.0.1:9443 --insecure --sessions 50 --rps 200 --warmup-seconds 30 --duration-seconds 120 --out reports/gateway-capacity-preflight-200rps.json
```

Expected: P95 < 30 ms, P99 < 75 ms, error rate < 0.1%, and achieved RPS within one scheduled request of 200. Retain a failed report and stop before the formal run.

- [ ] **Step 5: Commit passing preflight evidence**

```bash
git add reports/gateway-capacity-smoke-compose-3gateway.json reports/gateway-capacity-preflight-200rps.json
git commit -m "test: record three-gateway capacity preflight"
```

### Task 5: Execute Formal Qualification

**Files:**
- Create: `reports/gateway-capacity.json`
- Modify: `docs/productization-handoff.md`

- [ ] **Step 1: Run only after Task 4 passes**

```bash
python3 loadtest/run_capacity.py --base-url https://127.0.0.1:9443 --insecure --sessions 50 --rps 200 --warmup-seconds 120 --duration-seconds 900 --out reports/gateway-capacity.json
```

Expected: 180,000 planned measurement calls, every gate passes, and no dropped or late calls.

- [ ] **Step 2: Inspect the formal report**

```bash
jq '{schema, target, sessions, target_rps, warmup_seconds, duration_seconds, achieved_rps, measurement, results, criteria, resources}' reports/gateway-capacity.json
```

Expected: `gateway_capacity_eval.v4`, target `tls_mcp_gateway`, 50 sessions, 200 RPS, 120-second warm-up, 900-second measurement, and all criteria true.

- [ ] **Step 3: Record only inspected facts**

Append the report SHA-256, UTC timestamp, replica count, achieved RPS, P95, P99, and error rate. State `worker_backlog_status: not_instrumented`; do not invent a queue metric.

- [ ] **Step 4: Re-run verification**

```bash
python3 -m unittest tests.test_gateway_http tests.test_postgres_store_unit tests.test_cli_store_factory tests.test_capacity_tools tests.test_compose_product -v
docker compose -p traceguard-phase6 ps
```

Expected: tests pass and all qualification services are healthy.

- [ ] **Step 5: Commit evidence**

```bash
git add reports/gateway-capacity.json docs/productization-handoff.md
git commit -m "test: record phase 6 gateway capacity qualification"
```
