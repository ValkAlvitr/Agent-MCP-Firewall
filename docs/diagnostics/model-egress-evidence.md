# Model egress evidence

The pre-cleanup runtime snapshot records gateway/backend/observer/TLS container
states, plus separate Agent/model-proxy states and the proxy status projection.
All containers must belong to the current Compose project. Missing, duplicate
or invalid states produce a capture error; they never imply a healthy service.
These are additive fields of `traceguard_runtime_diagnostics.v1`:

- `agent_services`: container service, status, running/OOM flags, exit code and
  restart count. This is container evidence, not a model-process health probe.
- `model_proxy_status`: allowed/denied CONNECT counters and the latest 50
  connection failures. Each failure contains only `stage=upstream_connect`, an
  allowlisted exception type and an integer OS errno (or null).
- `capture_errors`: independent failures for logs, backend-side container
  states, Agent-side states and proxy status. Other successful captures survive.

The archived projection excludes denied targets, container names/environment,
credentials, request/response text, exception prose and file content. Proxy
history is bounded; it is neither a complete event journal nor a request-level
correlation mechanism. Proxy counters count tunnels, not provider requests or
billable tokens.

The proxy bridges encrypted bytes and does not terminate TLS. A failed DNS/TCP
connection can produce a proxy connection event. A TLS handshake or HTTP/API
failure after CONNECT cannot be diagnosed from that event list: use the
existing sanitized client exception chain and available provider metadata.
An empty list does not prove successful TLS, a healthy provider, or zero usage.
No new retries, model requests, authorization decisions or error-handling
semantics are introduced by this collection.

The incomplete 2026-11-05 comparison predates these diagnostics. Its connection
failure remains unlocalized. New synthetic fault checks validate observability;
they cannot recover missing historical evidence or reconcile provider usage.
