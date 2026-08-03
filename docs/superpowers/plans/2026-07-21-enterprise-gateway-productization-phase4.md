# Enterprise Gateway Productization Phase 4 Plan

### Task 1: Define telemetry primitives

- Add bounded metric counters, gauges, and latency histograms.
- Add structured JSON logging with redaction and correlation hashes.
- Add deterministic quantile and SLO evaluation helpers.

### Task 2: Instrument services

- Instrument Gateway decisions, Control Plane requests, Store transactions,
  Worker claims/retries, SOC delivery, and Qdrant reconciliation.
- Keep telemetry failures non-blocking and bounded.

### Task 3: Add private metrics and trace export

- Add a private metrics endpoint and Compose metrics profile.
- Add optional OpenTelemetry exporter configuration without mandatory collector
  availability.
- Add endpoint access and secret-redaction tests.

### Task 4: Dashboards and alerts

- Add dashboard definitions for request, latency, decisions, backlog, and
  dependency health.
- Add alert rules for SLO breach, dependency outage, policy failure, lease
  expiry, and dead-letter growth.

### Task 5: Observability qualification

- Run deterministic load fixtures and fault simulations.
- Verify telemetry cardinality, redaction, and exporter failure behavior.
- Publish safe JSON evidence without raw requests or credentials.

### Task 6: Handoff

- Document scrape endpoints, retention, alert ownership, and residual risks.
- Keep capacity claims limited to measured evidence and configuration.
