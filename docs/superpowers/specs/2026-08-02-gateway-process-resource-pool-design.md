# Gateway Process Resource Pool Design

Each Gateway process owns bounded pools of PostgreSQL Stores and Streamable HTTP backends. A request borrows one of each, performs policy enforcement and the primary summary/outbox transaction, then returns both. Pool exhaustion is counted as a capacity error; no unbounded queue is introduced.

Nginx continues one request per upstream connection. Backend pooling removes per-request construction without sharing one backend concurrently. Audit semantics and dual PostgreSQL topology remain unchanged.

