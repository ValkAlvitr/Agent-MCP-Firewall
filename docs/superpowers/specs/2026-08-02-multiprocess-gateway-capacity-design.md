# Multi-Process Gateway Capacity Design

Run each named Gateway container under a process supervisor with four independent HTTP listener processes. Each process owns its Streamable HTTP backend and PostgreSQL connection state. Nginx keeps round-robin routing across the three containers.

The public TLS MCP contract, synchronous primary audit summary/outbox transaction, and independent audit database remain unchanged. Per-process in-flight work is bounded; rejected work is measured as capacity error rather than queued invisibly.

Validation requires process health, connection isolation, 200 RPS preflight, audit outbox drain, and only then the formal qualification run.

