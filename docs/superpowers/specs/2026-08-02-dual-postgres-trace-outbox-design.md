# Dual PostgreSQL Trace Outbox Design

Gateway writes its audit summary and gateway_trace_expand job atomically to the primary PostgreSQL database. The Worker claims and completes jobs only on that primary database.

The Worker writes full trace evidence to a separate audit PostgreSQL database. It first inserts the matching audit session by its original ID, then inserts events using stable outbox event IDs. Both audit writes are conflict-safe, so retries after an audit commit but before primary job completion do not duplicate data.

Primary job completion occurs only after the audit database transaction succeeds. A failure leaves the primary job retryable; dead-letter remains visible on the primary database. Compose uses distinct audit database service, volume, password secret, and Worker audit DSN. Gateway has no network credentials for the audit database.

