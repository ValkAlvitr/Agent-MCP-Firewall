# Worker Backlog Monitoring Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Record durable Worker backlog evidence in capacity reports, expose bounded queue gauges through a private `/metrics` endpoint, and alert on sustained backlog or dead letters.

**Architecture:** Both store implementations provide one aggregate-only `worker_backlog_snapshot(now=...)` contract. The Worker refreshes fixed-label gauges after each polling tick and serves its existing Prometheus renderer only on the Compose-private network. The capacity runner optionally reads that private endpoint at the measurement boundary, serializes an explicit collection result, and never substitutes an unavailable result with zero.

**Tech Stack:** Python 3 standard library, SQLite, PostgreSQL/psycopg, Docker Compose, unittest.

---

## File Structure

- `traceguard/store_protocol.py`: declares the backend-neutral queue snapshot contract.
- `traceguard/store.py`: SQLite aggregate query and normalized snapshot result.
- `traceguard/postgres_store.py`: PostgreSQL aggregate query and normalized snapshot result.
- `traceguard/service.py`: refreshes bounded Worker gauges and runs the private metrics server alongside the Worker loop.
- `traceguard/cli.py`: gives the `worker` command private metrics host/port options and constructs its registry.
- `docker-compose.yml`: configures the Worker metrics listener without publishing it to the host.
- `loadtest/run_capacity.py`: requests and parses a private Worker metrics scrape; records instrumented or explicit unavailable status.
- `traceguard/alerts.py`: evaluates sustained backlog input and produces breach-specific reasons.
- `tests/test_worker_jobs.py`, `tests/test_service_entrypoints.py`, `tests/test_metrics_http.py`, `tests/test_capacity_tools.py`, `tests/test_alerts.py`, `tests/test_compose_product.py`: behavioral and deployment assertions.
- `loadtest/README.md`, `实验准备.md`: documents the private scrape invocation and monitoring evidence semantics.

### Task 1: Define and Test Queue Snapshot Storage Contract

**Files:**
- Modify: `traceguard/store_protocol.py:WorkerJobStore`
- Modify: `traceguard/store.py:AuditStore worker job methods`
- Modify: `traceguard/postgres_store.py:PostgresAuditStore worker job methods`
- Test: `tests/test_worker_jobs.py`
- Test: `tests/support/store_contract.py`

- [ ] **Step 1: Write failing SQLite snapshot tests**

```python
def test_worker_backlog_snapshot_contains_only_aggregate_queue_state(self):
    with patch("traceguard.store.time", return_value=100):
        store = AuditStore(self.path)
        store.enqueue_worker_job(job_type="soc", idempotency_key="pending", payload={"secret": "x"}, next_attempt_at=999)
        retrying = store.enqueue_worker_job(job_type="soc", idempotency_key="retrying", payload={}, next_attempt_at=100)
    store.claim_worker_job(worker_id="worker-a", now=100)
    store.retry_worker_job(retrying["id"], worker_id="worker-a", next_attempt_at=200)
    store.claim_worker_job(worker_id="worker-a", now=200)
    snapshot = store.worker_backlog_snapshot(now=220)
    self.assertEqual(snapshot, {
        "pending": 1, "running": 1, "completed": 0, "dead_letter": 0,
        "queue_depth": 2, "retrying_count": 1, "oldest_pending_age_seconds": 120.0,
    })
    self.assertNotIn("payload", str(snapshot))

def test_worker_backlog_snapshot_is_zero_for_empty_queue(self):
    self.assertEqual(store.worker_backlog_snapshot(now=100), {
        "pending": 0, "running": 0, "completed": 0, "dead_letter": 0,
        "queue_depth": 0, "retrying_count": 0, "oldest_pending_age_seconds": 0.0,
    })
```

- [ ] **Step 2: Run the focused test to verify failure**

Run: `python -m unittest tests.test_worker_jobs -v`

Expected: FAIL because `worker_backlog_snapshot` is undefined.

- [ ] **Step 3: Declare and implement the minimal backend-neutral API**

Add this signature to `WorkerJobStore`:

```python
def worker_backlog_snapshot(self, *, now: float | None = None) -> dict[str, float | int]: ...
```

In both stores, execute one aggregate query equivalent to:

```sql
SELECT
  COUNT(*) FILTER (WHERE status = 'pending') AS pending,
  COUNT(*) FILTER (WHERE status = 'running') AS running,
  COUNT(*) FILTER (WHERE status = 'completed') AS completed,
  COUNT(*) FILTER (WHERE status = 'dead_letter') AS dead_letter,
  COUNT(*) FILTER (WHERE status IN ('pending', 'running') AND attempts > 0) AS retrying_count,
  MIN(created_at) FILTER (WHERE status = 'pending') AS oldest_pending_created_at
FROM worker_jobs
```

Use SQLite `SUM(CASE WHEN ... THEN 1 ELSE 0 END)` equivalents. Normalize missing counts to zero, calculate `queue_depth = pending + running`, and calculate `max(0.0, now - oldest_pending_created_at)` rounded to three decimal places. Return only the seven documented scalar keys.

- [ ] **Step 4: Add the contract assertion and run store tests**

Add `worker_backlog_snapshot` tests to `tests/support/store_contract.py` so the existing optional PostgreSQL suite exercises the same result shape.

Run: `python -m unittest tests.test_worker_jobs tests.test_store_backends -v`

Expected: PASS for SQLite; PostgreSQL contract remains skipped unless `TRACEGUARD_TEST_POSTGRES_DSN` is set.

- [ ] **Step 5: Commit the storage contract**

```bash
git add traceguard/store_protocol.py traceguard/store.py traceguard/postgres_store.py tests/test_worker_jobs.py tests/support/store_contract.py
git commit -m "feat: add worker backlog snapshot contract"
```

### Task 2: Publish Bounded Worker Gauges on the Private Endpoint

**Files:**
- Modify: `traceguard/service.py:DurableWorkerScheduler and run_worker`
- Modify: `traceguard/cli.py:worker parser and _worker`
- Modify: `docker-compose.yml:traceguard-worker`
- Test: `tests/test_service_entrypoints.py`
- Test: `tests/test_metrics_http.py`
- Test: `tests/test_compose_product.py`

- [ ] **Step 1: Write failing gauge-refresh and renderer tests**

```python
def test_durable_scheduler_refreshes_fixed_label_backlog_gauges(self):
    metrics = MetricRegistry()
    store.enqueue_worker_job(job_type="soc", idempotency_key="pending", payload={}, next_attempt_at=999)
    DurableWorkerScheduler(store, "worker-a", {"soc": lambda _job: None}, metrics=metrics).run_once(now=100)
    output = render_prometheus(metrics)
    self.assertIn('worker_queue_depth{service="worker"} 1.0', output)
    self.assertIn('worker_jobs_pending{service="worker"} 1.0', output)
    self.assertIn('worker_oldest_pending_age_seconds{service="worker"} 0.0', output)
```

Add a Compose test asserting `traceguard-worker` has `TRACEGUARD_WORKER_METRICS_HOST: 0.0.0.0`, `TRACEGUARD_WORKER_METRICS_PORT: 9100`, `networks: [private]`, and no `ports:` mapping.

- [ ] **Step 2: Run the focused tests to verify failure**

Run: `python -m unittest tests.test_service_entrypoints tests.test_metrics_http tests.test_compose_product -v`

Expected: FAIL because queue gauges and Worker metrics listener configuration do not exist.

- [ ] **Step 3: Implement refresh and private listener lifecycle**

Add a scheduler helper that calls `store.worker_backlog_snapshot(now=...)`, then writes these gauges with only `{"service": "worker"}`:

```python
for name, value in {
    "worker_queue_depth": snapshot["queue_depth"],
    "worker_jobs_pending": snapshot["pending"],
    "worker_jobs_running": snapshot["running"],
    "worker_jobs_dead_letter": snapshot["dead_letter"],
    "worker_oldest_pending_age_seconds": snapshot["oldest_pending_age_seconds"],
    "worker_retrying_jobs": snapshot["retrying_count"],
}.items():
    self.metrics.set_gauge(name, value, labels={"service": "worker"})
```

Call it in a `finally` block in `run_once`, so idle and handled ticks refresh state. Catch snapshot exceptions there, increment the fixed-label counter `worker_backlog_snapshot_failures`, and continue processing.

Extend `run_worker` with optional `metrics`, `metrics_host`, and `metrics_port` arguments. Start `serve_metrics(metrics, host=metrics_host, port=metrics_port, stop=stopped.is_set)` in a daemon thread when a registry is supplied. In `cli.py`, construct one `MetricRegistry`, pass it to the scheduler and `run_worker`, and provide worker parser defaults from `TRACEGUARD_WORKER_METRICS_HOST`/`TRACEGUARD_WORKER_METRICS_PORT`.

Configure `traceguard-worker` in Compose with host `0.0.0.0`, port `9100`, and private network only. Do not add `ports:`.

- [ ] **Step 4: Run focused unit and Compose tests**

Run: `python -m unittest tests.test_service_entrypoints tests.test_metrics_http tests.test_compose_product -v`

Expected: PASS.

- [ ] **Step 5: Commit private metrics publication**

```bash
git add traceguard/service.py traceguard/cli.py docker-compose.yml tests/test_service_entrypoints.py tests/test_metrics_http.py tests/test_compose_product.py
git commit -m "feat: expose private worker backlog metrics"
```

### Task 3: Add Capacity-Report Backlog Evidence

**Files:**
- Modify: `loadtest/run_capacity.py`
- Modify: `loadtest/README.md`
- Test: `tests/test_capacity_tools.py`

- [ ] **Step 1: Write failing metrics-scrape parser tests**

```python
def test_collect_worker_backlog_parses_private_prometheus_gauges(self):
    body = b'''worker_queue_depth{service="worker"} 4\nworker_jobs_pending{service="worker"} 3\nworker_jobs_running{service="worker"} 1\nworker_jobs_dead_letter{service="worker"} 2\nworker_oldest_pending_age_seconds{service="worker"} 61\nworker_retrying_jobs{service="worker"} 1\n'''
    with patch("loadtest.run_capacity._request_text", return_value=(200, body.decode())):
        snapshot, status = collect_worker_backlog("http://traceguard-worker:9100/metrics")
    self.assertEqual(status, "instrumented")
    self.assertEqual(snapshot["queue_depth"], 4)
    self.assertEqual(snapshot["oldest_pending_age_seconds"], 61.0)

def test_collect_worker_backlog_does_not_replace_scrape_failure_with_zero(self):
    with patch("loadtest.run_capacity._request_text", return_value=(503, "")):
        snapshot, status = collect_worker_backlog("http://traceguard-worker:9100/metrics")
    self.assertIsNone(snapshot)
    self.assertEqual(status, "unavailable_http_503")
```

- [ ] **Step 2: Run the focused test to verify failure**

Run: `python -m unittest tests.test_capacity_tools -v`

Expected: FAIL because the text request and backlog collection helpers are undefined.

- [ ] **Step 3: Implement explicit, read-only scrape collection**

Add `_request_text(url, insecure=False)` using the existing `http.client` connection behavior, and `collect_worker_backlog(metrics_url, insecure=False)`. Parse only exact fixed metric names and `service="worker"`; require all six gauges; convert count gauges to integers and age to float. Return `(None, "not_configured")` when no URL is configured, and `(None, "unavailable_<reason>")` for non-200, missing, malformed, or transport responses.

Add `--worker-metrics-url`, defaulting to `TRACEGUARD_WORKER_METRICS_URL`. At the end of measurement call the collector and write:

```python
"resources": {
    "host_sample": sample_host_metrics(),
    "worker_backlog": snapshot,
    "worker_backlog_status": status,
}
```

Do not add a backlog condition to `report["criteria"]`.

Document that the runner must run in a container attached to the Compose `private` network, or otherwise be given a private reachable metrics URL; the Worker endpoint is never published to the host.

- [ ] **Step 4: Run capacity tests**

Run: `python -m unittest tests.test_capacity_tools -v`

Expected: PASS.

- [ ] **Step 5: Commit capacity evidence support**

```bash
git add loadtest/run_capacity.py loadtest/README.md tests/test_capacity_tools.py
git commit -m "feat: record worker backlog capacity evidence"
```

### Task 4: Make Alert Inputs Thresholded and Evidence-Oriented

**Files:**
- Modify: `traceguard/alerts.py`
- Test: `tests/test_alerts.py`
- Modify: `实验准备.md:monitoring qualification notes`

- [ ] **Step 1: Write failing alert boundary tests**

```python
def test_worker_backlog_alert_allows_transient_queue_work(self):
    alerts = evaluate_alerts(
        decision_latencies_ms=[1], request_count=1, error_count=0,
        worker_backlog=100, worker_oldest_pending_age_seconds=60,
        postgres_available=True, policy_verified=True, dead_letter_count=0,
    )
    self.assertFalse(next(alert for alert in alerts if alert.name == "worker_backlog").fired)

def test_worker_backlog_alert_fires_for_depth_or_age_breach(self):
    alerts = evaluate_alerts(
        decision_latencies_ms=[1], request_count=1, error_count=0,
        worker_backlog=101, worker_oldest_pending_age_seconds=61,
        postgres_available=True, policy_verified=True, dead_letter_count=1,
    )
    self.assertEqual({alert.name for alert in alerts if alert.fired}, {"worker_backlog", "worker_dead_letter"})
```

- [ ] **Step 2: Run the focused test to verify failure**

Run: `python -m unittest tests.test_alerts -v`

Expected: FAIL because the evaluator has no oldest-pending input and treats any nonzero backlog as a breach.

- [ ] **Step 3: Implement thresholded input evaluation**

Update the evaluator signature to accept `worker_oldest_pending_age_seconds: float = 0.0` after `worker_backlog`. Compute `backlog_breached = worker_backlog > 100 or worker_oldest_pending_age_seconds > 60`. Set the reason to the exact breached condition, with depth taking precedence when both breach. Keep dead-letter behavior at `dead_letter_count > 0` and leave all other alert logic unchanged.

Update the monitoring note in `实验准备.md` to describe private metrics, aggregate queue fields, capacity report statuses, and the two thresholds. Do not add personal approval or contact information to project files.

- [ ] **Step 4: Run alert tests**

Run: `python -m unittest tests.test_alerts -v`

Expected: PASS.

- [ ] **Step 5: Commit alert inputs and qualification documentation**

```bash
git add traceguard/alerts.py tests/test_alerts.py 实验准备.md
git commit -m "feat: alert on sustained worker backlog"
```

### Task 5: Integrate and Verify the Qualification Environment

**Files:**
- Modify: `reports/gateway-capacity.json` only after a successful formal qualification rerun
- Modify: `reports/phase6-qualification-status.json` only after evidence is verified

- [ ] **Step 1: Run the complete targeted regression suite**

Run:

```bash
python -m unittest \
  tests.test_worker_jobs tests.test_store_backends tests.test_service_entrypoints \
  tests.test_metrics_http tests.test_capacity_tools tests.test_alerts \
  tests.test_compose_product -v
```

Expected: PASS, with only the existing optional PostgreSQL contract suite skipped when no test DSN is configured.

- [ ] **Step 2: Validate Compose configuration without starting services**

Run: `docker compose config --quiet`

Expected: exit 0 with no output; Worker has no host `ports` publication.

- [ ] **Step 3: Run a private-network smoke scrape**

Run after the qualification Compose environment is healthy:

```bash
docker compose exec -T traceguard-worker python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:9100/metrics', timeout=3).read().decode())"
```

Expected: output includes all six `worker_` gauges with `service="worker"` and contains no payload or credential material.

- [ ] **Step 4: Run a short capacity smoke inside the private network**

Run the capacity runner from an ephemeral container that joins the Compose `private` network, passing `--worker-metrics-url http://traceguard-worker:9100/metrics`, then inspect the JSON.

Expected: `resources.worker_backlog_status` is `instrumented`, `resources.worker_backlog` has all seven aggregate keys, and capacity criteria retain their existing interpretation.

- [ ] **Step 5: Run the formal qualification only after smoke evidence is instrumented**

Run the required 50-session, 200-RPS, 120-second warm-up, 900-second measurement workload in the same private-network context. Save the report to `reports/gateway-capacity.json`; retain the existing P95, P99, error-rate, and target-RPS gates; verify the queue evidence is present before updating Phase 6 status.

- [ ] **Step 6: Commit verified evidence separately**

```bash
git add reports/gateway-capacity.json reports/phase6-qualification-status.json
git commit -m "test: record instrumented worker backlog qualification"
```
