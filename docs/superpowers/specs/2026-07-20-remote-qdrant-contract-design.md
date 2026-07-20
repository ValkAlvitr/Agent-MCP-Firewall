# Remote Qdrant Contract Test Design

## Goal

Verify the existing `RAGConnector` contract against an explicitly configured
remote Qdrant HTTP endpoint without changing production connector behavior or
default offline tests.

## Scope

Add a test-only `RemoteQdrantConnector` under `tests/support/`. It uses
`QdrantClient(url=...)` and implements the same seven `RAGConnector` methods as
the deterministic in-memory backend. It is invoked only by an explicit remote
test command and never reads `.env` files or prints credentials.

The remote collection is caller-provided. The test verifies the configured
schema (`vector_size=8`, `distance=cosine`) and uses a unique test namespace or
cleans only points owned by the test. It must not delete unrelated collections.

## Behavior

The adapter reuses existing domain validation, `HashEmbedding`, deterministic
point IDs, payload hashes, retrieval-hit validation, and bounded deterministic
ordering. Remote failures map to safe connector error categories. Endpoint and
authorization details are excluded from test output and handoff evidence.

## Execution Boundary

The remote test is skipped unless an explicit endpoint variable is supplied,
for example `TRACEGUARD_QDRANT_URL`. API key support is passed only through the
Qdrant client configuration and is never logged. Default unit tests remain
offline and must not instantiate the remote adapter.

## Acceptance Criteria

- The configured `traceguard-rag-contract` collection passes the shared
  contract and parity checks against local/in-memory expectations.
- Default unit tests do not require Qdrant HTTP availability.
- Remote test output contains only safe counts, result status, and model/schema
  identifiers, with no endpoint credentials or payload contents.
- Remote Qdrant evidence is explicitly distinguished from local Qdrant and
  deterministic in-memory evidence.
