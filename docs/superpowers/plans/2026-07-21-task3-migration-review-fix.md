# Task 3 Migration Review Fix Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (recommended). Steps use checkbox (`- [ ]`) syntax.

**Goal:** Make schema migration state validation strict and make each migration's DDL and metadata write atomic through dependency-free transaction callbacks.

**Architecture:** Keep `apply_migrations` callback-based and backward compatible for existing callers. Optional `begin`, `commit`, and `rollback` callbacks delimit each new migration; failures rollback and become `StoreMigrationError("migration_apply_failed")`. `_applied_hashes` validates exact record shape and canonical version/hash values before building the map.

**Tech Stack:** Python 3.10+, unittest, standard-library typing only.

### Task 1: Regression tests

**Files:** `tests/test_postgres_schema.py`

- [x] Add tests for duplicate and malformed applied records, apply failure normalization, and rollback callback invocation.
- [x] Run the focused tests and confirm the new tests fail against current behavior.

### Task 2: Migration implementation

**Files:** `traceguard/postgres_schema.py`

- [x] Add strict record validation with `migration_state_invalid` and no silent overwrite.
- [x] Add optional transaction callbacks and wrap each new migration's DDL plus metadata insert.
- [x] Normalize migration execution and commit failures to `migration_apply_failed`, invoking rollback.

### Task 3: Verification and commit

**Files:** `traceguard/postgres_schema.py`, `tests/test_postgres_schema.py`

- [x] Run `python -m unittest tests.test_postgres_schema tests.test_store tests.test_store_factory`.
- [x] Run `git diff --check` and inspect the diff.
- [ ] Commit the implementation and regression tests.
