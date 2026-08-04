# Worker Consumer Scaling Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Scale durable Worker consumers safely and collect a global, backend-neutral Worker backlog snapshot in formal capacity reports.

**Architecture:** Each scaled Worker uses its container hostname as the default lease owner, while PostgreSQL retains exclusive job assignment with `FOR UPDATE SKIP LOCKED`. A read-only `worker-backlog-snapshot` CLI runs inside any private Worker replica; the host capacity runner invokes an explicit argv command at the measurement boundary and serializes only aggregate state.

**Tech Stack:** Python 3 standard library, PostgreSQL, Docker Compose, unittest.

---

## File Structure

- `traceguard/cli.py`: adds Worker identity selection and aggregate snapshot command.
- `traceguard/service.py`: permits scaled consumers without per-replica metrics listener conflicts.
- `docker-compose.yml`: makes metrics listening opt-in and scale-safe for `traceguard-worker`.
- `loadtest/run_capacity.py`: invokes a no-shell snapshot command and records its JSON output.
- `tests/test_service_entrypoints.py`: checks ID precedence and snapshot command output.
- `tests/test_capacity_tools.py`: checks command parsing, success, malformed output, and command failure status.
- `tests/test_compose_product.py`: checks private Worker scaling configuration and no port publication.
- `loadtest/README.md`, `实验准备.md`: documents qualification invocation and evidence semantics.

### Task 1: Make Worker Lease Owners Unique When Scaled

**Files:**
- Modify: `traceguard/cli.py:worker parser and _worker`
- Modify: `traceguard/service.py:run_worker`
- Modify: `docker-compose.yml:traceguard-worker`
- Test: `tests/test_service_entrypoints.py`
- Test: `tests/test_compose_product.py`

- [ ] **Step 1: Write failing identity and listener tests**

```python
def test_worker_uses_explicit_identity_before_environment_and_hostname(self):
    args = argparse.Namespace(interval=1.0, worker_id="explicit", metrics_host="", metrics_port=0)
    with patch.object(cli, "run_worker") as worker:
        cli._worker(args)
    self.assertEqual(worker.call_args.kwargs["scheduler"].worker_id, "explicit")

def test_worker_uses_environment_identity_before_hostname(self):
    args = argparse.Namespace(interval=1.0, worker_id="", metrics_host="", metrics_port=0)
    with patch.dict(os.environ, {"TRACEGUARD_WORKER_ID": "replica-a"}):
        with patch.object(cli, "run_worker") as worker:
            cli._worker(args)
    self.assertEqual(worker.call_args.kwargs["scheduler"].worker_id, "replica-a")
```

Add a Compose assertion that Worker metrics host is empty and no `ports:` mapping exists, so `docker compose up --scale traceguard-worker=12` has no listener collision.

- [ ] **Step 2: Run focused tests to verify failure**

Run: `python -m unittest tests.test_service_entrypoints tests.test_compose_product -v`

Expected: FAIL because the Worker ID is hard-coded as `traceguard-worker` and metrics listener is always configured.

- [ ] **Step 3: Implement scale-safe identity and metrics defaults**

Add parser support:

```python
worker_parser.add_argument("--worker-id", default=os.environ.get("TRACEGUARD_WORKER_ID", ""))
```

In `_worker`, choose `args.worker_id`, then `TRACEGUARD_WORKER_ID`, then `socket.gethostname()`. Pass empty metrics host/zero port as `metrics=None` to `run_worker`; otherwise retain the existing registry and listener behavior. Set `TRACEGUARD_WORKER_METRICS_HOST: ""` and `TRACEGUARD_WORKER_METRICS_PORT: 0` in Compose. Do not add `container_name`, `ports`, or a public listener.

- [ ] **Step 4: Run focused tests**

Run: `python -m unittest tests.test_service_entrypoints tests.test_compose_product -v`

Expected: PASS.

- [ ] **Step 5: Commit identity support**

```bash
git add traceguard/cli.py traceguard/service.py docker-compose.yml tests/test_service_entrypoints.py tests/test_compose_product.py
git commit -m "feat: support unique scaled worker identities"
```

### Task 2: Add a Read-Only Global Snapshot Command

**Files:**
- Modify: `traceguard/cli.py:worker command registration and handler`
- Test: `tests/test_service_entrypoints.py`

- [ ] **Step 1: Write a failing snapshot command test**

```python
def test_worker_backlog_snapshot_command_emits_only_aggregate_json(self):
    store = MagicMock()
    store.worker_backlog_snapshot.return_value = {
        "pending": 2, "running": 1, "completed": 3, "dead_letter": 0,
        "queue_depth": 3, "retrying_count": 1, "oldest_pending_age_seconds": 4.5,
    }
    with patch.object(cli, "create_store", return_value=store), patch("builtins.print") as output:
        cli._worker_backlog_snapshot(argparse.Namespace())
    self.assertEqual(json.loads(output.call_args.args[0])["queue_depth"], 3)
    self.assertNotIn("dsn", output.call_args.args[0])
    store.close.assert_called_once()
```

- [ ] **Step 2: Run focused test to verify failure**

Run: `python -m unittest tests.test_service_entrypoints.ServiceEntrypointTests.test_worker_backlog_snapshot_command_emits_only_aggregate_json -v`

Expected: FAIL because `_worker_backlog_snapshot` and the CLI command do not exist.

- [ ] **Step 3: Implement the read-only CLI boundary**

Register `worker-backlog-snapshot` with `_worker_backlog_snapshot`. The handler must call `create_store(parse_store_config())`, print one compact JSON object from `store.worker_backlog_snapshot()`, and close the store in `finally`. Validate its keys exactly before printing:

```python
required = {"pending", "running", "completed", "dead_letter", "queue_depth", "retrying_count", "oldest_pending_age_seconds"}
if set(snapshot) != required:
    raise SystemExit("worker backlog snapshot is incomplete")
print(json.dumps(snapshot, sort_keys=True, separators=(",", ":")))
```

- [ ] **Step 4: Run focused tests**

Run: `python -m unittest tests.test_service_entrypoints -v`

Expected: PASS.

- [ ] **Step 5: Commit the snapshot command**

```bash
git add traceguard/cli.py tests/test_service_entrypoints.py
git commit -m "feat: add worker backlog snapshot command"
```

### Task 3: Record the Global Snapshot in Capacity Evidence

**Files:**
- Modify: `loadtest/run_capacity.py`
- Modify: `loadtest/README.md`
- Test: `tests/test_capacity_tools.py`

- [ ] **Step 1: Write failing command-collection tests**

```python
def test_collect_worker_backlog_command_reads_aggregate_json(self):
    payload = '{"completed":3,"dead_letter":0,"oldest_pending_age_seconds":4.5,"pending":2,"queue_depth":3,"retrying_count":1,"running":1}'
    with patch("loadtest.run_capacity.subprocess.run", return_value=CompletedProcess(["snapshot"], 0, payload, "")):
        snapshot, status = collect_worker_backlog_command("docker compose exec -T traceguard-worker traceguard worker-backlog-snapshot")
    self.assertEqual(status, "instrumented")
    self.assertEqual(snapshot["completed"], 3)

def test_collect_worker_backlog_command_reports_failure_without_snapshot(self):
    with patch("loadtest.run_capacity.subprocess.run", return_value=CompletedProcess(["snapshot"], 1, "", "database unavailable")):
        snapshot, status = collect_worker_backlog_command("docker compose exec -T traceguard-worker traceguard worker-backlog-snapshot")
    self.assertIsNone(snapshot)
    self.assertEqual(status, "unavailable_command_exit_1")
```

- [ ] **Step 2: Run focused test to verify failure**

Run: `python -m unittest tests.test_capacity_tools -v`

Expected: FAIL because command collection is undefined.

- [ ] **Step 3: Implement no-shell collection and precedence**

Add `--worker-backlog-command`, defaulting to `TRACEGUARD_WORKER_BACKLOG_COMMAND`. Parse it with `shlex.split`, call `subprocess.run(..., shell=False, capture_output=True, text=True, timeout=15)`, and parse exactly one JSON object with the seven required aggregate keys. Return explicit `unavailable_command_*` statuses for empty command, nonzero exit, timeout, malformed JSON, and incomplete keys. When command is configured, it takes precedence over `--worker-metrics-url`; retain metrics scraping for single Worker local diagnostics.

- [ ] **Step 4: Run focused tests**

Run: `python -m unittest tests.test_capacity_tools -v`

Expected: PASS.

- [ ] **Step 5: Commit global capacity evidence**

```bash
git add loadtest/run_capacity.py loadtest/README.md tests/test_capacity_tools.py
git commit -m "feat: collect global worker backlog evidence"
```

### Task 4: Deploy and Requalify Scaled Consumers

**Files:**
- Modify: `实验准备.md:capacity monitoring procedure`
- Modify: `reports/gateway-capacity.json` only after a passing formal run
- Modify: `reports/phase6-qualification-status.json` only after verified qualification evidence

- [ ] **Step 1: Run complete targeted regressions and Compose validation**

Run:

```bash
python -m unittest tests.test_worker_jobs tests.test_store_backends tests.test_service_entrypoints tests.test_metrics_http tests.test_capacity_tools tests.test_alerts tests.test_compose_product -v
docker compose config --quiet
```

Expected: all selected tests pass; PostgreSQL integration tests may skip only when `TRACEGUARD_TEST_POSTGRES_DSN` is absent; Compose exits zero without publishing Worker ports.

- [ ] **Step 2: Rebuild and scale Workers**

Run the qualification Compose project with twelve replicas:

```bash
docker compose -p traceguard-requal-scaled-clean up -d --build --scale traceguard-worker=12
docker compose -p traceguard-requal-scaled-clean ps traceguard-worker
```

Expected: twelve running Worker containers, each with a distinct container hostname and no host port mapping.

- [ ] **Step 3: Verify global snapshot command**

Run from one replica:

```bash
docker compose -p traceguard-requal-scaled-clean exec -T traceguard-worker traceguard worker-backlog-snapshot
```

Expected: one JSON object with exactly seven aggregate fields and no credentials, payloads, job IDs, or errors.

- [ ] **Step 4: Drain prior failed-run backlog before measurement**

Poll the same snapshot command until `queue_depth` is zero or steadily falling. Record the aggregate-only result as operational evidence. Do not begin a new formal run while backlog is growing from the previous failed run.

- [ ] **Step 5: Run scaled smoke then formal qualification**

Use the host capacity runner against the existing TLS gateway and provide the snapshot command:

```bash
TRACEGUARD_WORKER_BACKLOG_COMMAND='docker compose -p traceguard-requal-scaled-clean exec -T traceguard-worker traceguard worker-backlog-snapshot' \
python loadtest/run_capacity.py --sessions 50 --rps 200 --max-in-flight 200 \
  --warmup-seconds 120 --duration-seconds 900 --out reports/gateway-capacity.json
```

Expected: target RPS sustains, all Gateway latency/error gates pass, `worker_backlog_status` is `instrumented`, and the post-run backlog is no longer increasing.

- [ ] **Step 6: Commit verified qualification evidence**

```bash
git add 实验准备.md reports/gateway-capacity.json reports/phase6-qualification-status.json
git commit -m "test: qualify scaled worker consumers"
```
