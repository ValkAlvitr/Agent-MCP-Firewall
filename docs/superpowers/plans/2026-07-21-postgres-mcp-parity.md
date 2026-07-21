# Postgres MCP Parity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Align Postgres MCP server get/update results with SQLite's public row contract and eliminate the update `KeyError`.

**Architecture:** Keep raw Postgres rows private to the store and centralize public MCP row normalization in one helper. Update reads raw configuration, writes it, then returns through the same normalization helper.

**Tech Stack:** Python, unittest, psycopg-compatible fake connection, SQLite store.

---

### Task 1: Add regression tests

**Files:**
- Modify: `tests/test_postgres_store_unit.py`
- Modify: `tests/support/store_contract.py`

- [ ] Add fake Postgres rows and tests asserting `get_mcp_server` returns `last_test`, decoded config fields, normalized booleans, and no internal `config` key.
- [ ] Add an update test asserting config changes persist and do not raise `KeyError`.
- [ ] Extend the SQLite contract assertions to check `last_test == {}` before and after update.
- [ ] Run the focused tests and confirm the new Postgres tests fail for the missing key/`KeyError`.

### Task 2: Normalize Postgres MCP rows

**Files:**
- Modify: `traceguard/postgres_store.py`

- [ ] Add a raw-row fetch/conversion boundary that copies rows before decoding.
- [ ] Decode JSON values whether the fake/database driver returns strings or dictionaries.
- [ ] Return `last_test` from `last_test_json`, normalize `enabled` and nullable `last_test_ok`, and expose config fields.
- [ ] Update `update_mcp_server` to read raw config before conversion and return the normalized row.
- [ ] Run focused tests and confirm they pass.

### Task 3: Verify and commit

**Files:**
- Verify: all changed files and repository diff

- [ ] Run Postgres/SQLite/store/server tests, `python -m compileall`, and `git diff --check`.
- [ ] Review the diff for scope and commit the implementation with a descriptive message.
- [ ] Report the resulting commit SHA and verification results.
