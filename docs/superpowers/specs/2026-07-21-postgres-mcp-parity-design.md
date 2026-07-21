# Postgres MCP Server Row Contract Parity

## Goal

Make Postgres `get_mcp_server` and `update_mcp_server` return the same public row contract as SQLite, including the `last_test` key, while preserving raw configuration for updates.

## Design

Add a Postgres-specific MCP row conversion helper. It copies the raw database row, decodes `config` and `last_test_json`, exposes `transport`, `command`, `args`, and `env`, normalizes `enabled` and nullable `last_test_ok`, and removes backend-only fields. `get_mcp_server` and the return path of `update_mcp_server` use this helper.

`update_mcp_server` obtains a raw database row before conversion, copies its decoded `config`, applies only supplied fields, persists that raw configuration, and then returns the converted row. This avoids reading `config` after conversion has removed it and prevents `KeyError`.

## Verification

Add fake-connection unit regressions for Postgres get/update output, including `last_test` and the absence of the internal `config` field. Add SQLite contract assertions for `last_test` on get and update. Run the relevant Postgres, SQLite, store, and server tests, `compileall`, and a whitespace/diff check.
