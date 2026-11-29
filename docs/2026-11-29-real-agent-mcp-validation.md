# Persistent MCP circuit live validation

The opt-in integration test exercises TraceGuard against the official MCP filesystem server package `@modelcontextprotocol/server-filesystem@2026.7.10`. It uses a fresh temporary workspace, SQLite audit database, and circuit directory. It makes no calls to a model or product database and never touches a user workspace.

Run the test with:

```sh
TRACEGUARD_RUN_LIVE_MCP_TESTS=1 python -m unittest tests.test_mcp_persistent_circuit_live -v
```

The test skips before launching any process unless `TRACEGUARD_RUN_LIVE_MCP_TESTS` is exactly `1`. With opt-in set, it also requires `npx` on `PATH`; npm downloads the pinned package as needed. The harness grants an exact host-owned scope to the first write only. It waits for a successful response from the real server, then makes audit event writes fail. It verifies that the first file exists with the expected SHA-256, recreates the backend process, proxy, and in-memory session state, attempts a second write, and verifies that the second file is absent and the backend has confirmed exactly one write. The recreated proxy is blocked by the durable marker.

## Operator workflow

Use the same audit database and backend configuration that the proxy uses. The `TRACEGUARD_CIRCUIT_DIR` environment variable selects the marker directory. If unset, TraceGuard uses `.traceguard-circuits` beside the local SQLite audit database. The directory must be owned by the current user with mode `0700`; marker files are private. Keep this directory stable across proxy restarts. The mechanism is single-host and relies on local filesystem locking and durable filesystem operations; it is not a distributed circuit store.

List validated markers for the audit database:

```sh
TRACEGUARD_CIRCUIT_DIR=/var/lib/traceguard/circuits \
  traceguard mcp-circuit list --audit-db /var/lib/traceguard/audit.sqlite3
```

Inspect one marker using the backend fingerprint returned by `list`:

```sh
traceguard mcp-circuit inspect --audit-db /var/lib/traceguard/audit.sqlite3 \
  --backend-sha256 <backend_sha256>
```

Before clearing, reconcile the uncertain operation with the backend's actual state and review the audit outage. Clearing only removes the selected marker; it does not undo a backend operation or repair missing audit records. If the operation's outcome cannot be established, preserve the marker and investigate. After reconciliation, use the inspected marker key prefix and full generation digest as the explicit confirmation:

```sh
traceguard mcp-circuit clear --audit-db /var/lib/traceguard/audit.sqlite3 \
  --backend-sha256 <backend_sha256> \
  --confirm 'clear:<first-12-marker-key-characters>:<generation_sha256>'
```

The backend identity binds the marker to the effective connection. For stdio launchers it includes the server/config identity and a digest of the command and effective environment; for HTTP it derives from the endpoint identity. Changes to the audit database path, backend configuration, or inherited environment can produce a different identity and therefore a different circuit. Keep the launcher configuration and environment stable when inspecting or recovering a circuit. The marker stores fingerprints and safe failure metadata rather than raw command arguments or environment values.

The circuit prevents automatic re-execution after an audit failure when backend execution may already have happened. It does not provide exactly-once execution: a backend may complete an operation while the caller loses its reply, and the marker cannot determine or reverse that outcome. Operators must reconcile the backend state before clearing and permitting another call.
