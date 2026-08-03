# Multi-Process Gateway Capacity Implementation Plan

**Goal:** Run four isolated Gateway listener processes per named Gateway container.

### Task 1: Process Supervisor
- [ ] Add failing CLI tests for a gateway supervisor command accepting worker count.
- [ ] Implement supervisor that starts four listener processes and forwards termination signals.
- [ ] Verify worker process health and isolated Store/backend creation.

### Task 2: Compose Deployment
- [ ] Add Compose tests for supervisor command and four-worker configuration.
- [ ] Change three Gateway services to supervisor entrypoint.
- [ ] Rebuild and verify process count.

### Task 3: Capacity Gate
- [ ] Run 200 RPS smoke and verify P95/P99/error rate plus outbox drain.
- [ ] Run formal qualification only after preflight passes.

