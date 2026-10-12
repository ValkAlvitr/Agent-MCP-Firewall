# Absolute upload deadline evaluation

Container qualification is currently blocked by the missing runtime and writable
memory cgroup. The [container boundary audit and execution requirements](upload-guard-container-validation.md)
record the actual capabilities, shared-network bypass paths and remaining tests.

The [full-chain connection-budget experiment](../reports/absolute-upload-full-chain-resources-20260921.md)
now covers 100 same-source and 128 total incomplete uploads, natural expiry and
recovery against real PostgreSQL services. Container memory limits, long-running
saturation and deployment bypass prevention are still unqualified.

Cost measurements are now available in the [matched P95 and isolated RSS report](../reports/absolute-upload-costs-20260921.md).
Three pairs showed mixed P95 differences; short memory trials reached 64 TLS
uploads. These do not certify a production memory cap or a stable 30 ms P95.

Latest evidence: [TCP admission and real PostgreSQL acceptance](../reports/absolute-upload-tcp-postgres-20260921.md)
now verifies rejection before TLS handshake, cross-source recovery, and the full
database restart suite through the candidate frontend. It remains an isolated
candidate; memory, matched performance and deployment isolation need evaluation.

Follow-up: the [isolated chain integration](../reports/absolute-upload-integration-20260921.md)
now covers real TLS HAProxy to TLS Nginx to the authenticated gateway, including
source-address preservation and negative TLS/audit controls. It uses a fake MCP
backend and injected audit failure; production deployment remains unchanged.

The [route and source-IP quota follow-up](../reports/absolute-upload-routes-quotas-20260921.md)
also verifies GET/DELETE forwarding and independent source quotas. Its HAProxy
quota rejects at HTTP-header completion, not at TCP admission; real control-plane
routes and database persistence still require integration tests.

HAProxy 2.8.16 is a viable candidate for a bounded, fully buffered MCP upload
stage, but is not yet a replacement for the deployed TLS Nginx edge. No Compose,
production proxy routing, dependency declarations or release archive changed in
this experiment. The binary and its Lua dependency were extracted into a private
/tmp directory, not installed as system services.

The packaged 2.8 manual confirms that `http-request wait-for-body time` returns
408 when its absolute body wait expires. It also explicitly permits processing
to continue when the request buffer fills. Using this rule alone is insufficient.
The reference is [HAProxy configuration](https://docs.haproxy.org/2.8/configuration.html#4.2-http-request%20wait-for-body);
the matching packaged-manual excerpt is retained with the diagnostic.

The experiment validates these HTTP request rules after parsing headers:

```haproxy
http-request deny deny_status 400 if { req.hdr(transfer-encoding) -m found }
http-request deny deny_status 400 unless { req.hdr(content-length) -m found }
http-request deny deny_status 413 if { req.body_size gt 1048576 }
http-request set-var(txn.expected) req.body_size
http-request wait-for-body time 400ms
http-request deny deny_status 400 if { req.body_len,sub(txn.expected) lt 0 }
```

This is a diagnostic fragment for fixed-length HTTP/1.1 MCP uploads, not a complete
production configuration. It deliberately rejects Transfer-Encoding and missing
Content-Length; it cannot be copied unconditionally onto GET/DELETE, UI, streaming
or other routes. The 400 ms body wait is a test setting. Header timeout is separate,
so this is not a single deadline covering TLS handshake, headers, body and backend
execution. A production 10-second header plus 10-second body budget could allow
roughly 20 seconds before dispatch, excluding the handshake.

Real loopback TLS HAProxy and a counting HTTP upstream produced these results:

| Buffer / validation | Partial 100,000-byte body with periodic bytes | Upstream dispatches before completion |
| --- | --- | ---: |
| 16 KiB, wait rule alone | Dispatched before full body; observed after 0.701 s | 1 |
| 16 KiB, completeness check | 400 immediately when buffering stopped | 0 |
| 2 MiB, completeness check | 408 after 0.402 s | 0 |

For the 2 MiB candidate, a complete 1 MiB body returned 200, a declared body of
1 MiB + 1 returned 413 without upstream dispatch, and Transfer-Encoding returned
400. New valid requests succeeded after rejection/timeout. The small-buffer
completeness guard prevents bypass but rejects otherwise valid larger uploads;
it does not preserve the project's 1 MiB compatibility by itself. The first config
check rejected unsupported default error code 411; using 400 resolved it.

The larger buffer has a material cost. At 256 active streams, one 2 MiB buffer per
stream alone is 512 MiB; request and response buffers plus TLS and process overhead
can require substantially more. This is an allocation estimate, not measured RSS
or a hard process memory bound. The diagnostic uses maxconn 16 and one thread.
Large headers can consume buffer space and cause a safe rejection even below the
body-size limit. Header limits, process memory limits and multi-client admission
need explicit validation before selecting production values.

The next integration should keep Nginx buffering and sticky authenticated routing
until equivalent behavior is verified. An HTTP-aware upload guard must terminate
or receive decrypted TLS; a TCP-only pass-through cannot inspect body deadlines.
Placing a guard in front of Nginx also changes the source IP seen by Nginx. Existing
per-IP budgets must not silently collapse into a single proxy-IP quota, and any
forwarded identity must be accepted only from a trusted private hop. TLS between
hops must be verified where used. The guard's public listener must be the only
externally reachable path if bypass prevention is required.

Decision: retain this as a verified feasibility experiment. Do not add the extra
proxy to Compose yet. Required next work is a private integration covering MCP
normal flows and malformed framing, repeated requests, trusted source-IP quotas,
TLS verification and audit fail-closed behavior, followed by measured memory and
P95 comparison. Docker, actual Nginx/gateway integration and production capacity
were not tested here.

[Results](../reports/absolute-upload-probe-20260921.json) ·
[Reproducer](../reports/absolute-upload-diagnostic/run.py)
