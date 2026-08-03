# Dual PostgreSQL Trace Outbox Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans task-by-task.

**Goal:** Isolate full trace-event expansion from Gateway PostgreSQL capacity traffic.

**Architecture:** Primary PostgreSQL retains atomic summary/outbox jobs. A separate audit PostgreSQL holds mirrored sessions and full events. Worker claims primary jobs, commits audit evidence idempotently, then completes primary jobs.

**Tech Stack:** Docker Compose, PostgreSQL 16, Python, unittest.

---

### Task 1: Audit Database Compose Boundary
- [ ] Add tests requiring a private audit-postgres service with separate volume and password file.
- [ ] Verify tests fail, then add service, secret, migration job, and Worker-only audit DSN configuration.
- [ ] Run Compose tests and config validation.

### Task 2: Dual Store Worker Contract
- [ ] Add failing tests for audit-session mirror creation, conflict-safe event insertion, and primary completion only after audit commit.
- [ ] Implement audit Store factory and Worker handler with primary/audit stores.
- [ ] Run Store and Worker tests.

### Task 3: Deployment And Capacity Gate
- [ ] Rebuild dual PostgreSQL environment and prove a TLS request creates a completed primary job plus complete audit-db evidence.
- [ ] Run 200 RPS short preflight; record primary outbox drain and audit-db dead-letter state.
- [ ] Only if gates pass, execute formal 120-second warm-up and 900-second measurement.

