# RAG Second Backend Contract Design

## Goal

Add a deterministic in-memory implementation of `RAGConnector` for protocol-level
contract testing. This validates that the connector contract is independent of
the Qdrant implementation without claiming remote Qdrant coverage.

## Scope

The in-memory connector is test support only. It must not read environment
variables, access the network, persist data, or replace
`QdrantLocalConnector` in production paths.

## Design

The test backend implements all `RAGConnector` operations:

- `ensure_collection`
- `ingest`
- `retrieve`
- `get_point`
- `upsert_point`
- `delete_point`
- `count`

It stores collections and points in isolated in-memory dictionaries. Collection
configuration records vector size and distance. Ingest uses the existing
`HashEmbedding`, `stable_point_id`, validation helpers, and immutable domain
types from `traceguard.rag_connector`.

Retrieval computes the same cosine score as the local connector, sorts results
by `(-score, point_id)`, and enforces the requested bounded limit. Stored payload
fields and hashes follow the existing connector contract so the same retrieval
evidence checks can be applied.

Errors use the existing connector error categories where the contract exposes
them: schema mismatch, duplicate identity, invalid point, collection missing,
operation failure, and invalid limit. Error messages must not echo chunk text,
payload content, or private identifiers.

## Test Structure

Extract the behavior-oriented tests from `tests/test_rag_connector.py` into a
parameterized contract suite. Run that suite against both:

1. `QdrantLocalConnector` backed by a temporary local directory.
2. The deterministic in-memory connector.

Keep pure value-object, hashing, UUID, and embedding golden tests independent
of a backend. Add focused in-memory tests for collection isolation, point
lifecycle, and state reset. Add deterministic tie-ordering and limit tests to
the shared contract suite.

The test output and assertions must not expose payload values or secret-like
identifiers. The suite must state in documentation and handoff records that it
provides protocol compatibility evidence only; it is not a remote Qdrant
integration test.

## Acceptance Criteria

- Both backends pass the same connector behavior contract tests.
- Retrieval result ordering and bounded top-k behavior are identical.
- Duplicate, schema, lifecycle, and invalid-input behavior is covered.
- Existing Qdrant recovery and full test suites remain passing.
- No remote endpoint, credential, or environment file is accessed.
- The design does not alter production recovery semantics.
