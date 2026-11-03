# Model proxy connection and tunnel timeouts

## Reproduced defect

The CONNECT proxy used `socket.create_connection(..., timeout=10)` and kept
that timeout for response forwarding. A synthetic local HTTPS origin returning
after 11 seconds caused the real OpenAI SDK to report `APIConnectionError`
after about 10 seconds through the proxy; the same response completed directly.
The experiment used only loopback traffic, an offline fixture key and synthetic
content. It did not use the provider, frozen cases or labels. This demonstrates
a proxy defect capable of producing the observed error class, but cannot prove
the cause of either historical incomplete attempt.

## Change

Keep the existing 10-second connection deadline and set a separate 60-second
upstream idle timeout after connection succeeds. Preserve the Agent client's
30-second timeout, zero retries, HTTPS destination allowlist, approved model,
credentials handling, evaluation protocol, thresholds and frozen data. Idle
tunnels remain bounded. Removing all timeouts would allow indefinite idle
waits; merely increasing the client's timeout would leave the 10-second proxy
cutoff in place. Neither alternative addresses this defect appropriately.

## Verification

Use real loopback socket tests with proportionally shortened deadlines for
delayed response delivery, finite idle expiry, and all three policy denials
(arbitrary hostname, literal IP, wrong port). Require the delayed response
test to fail before changing proxy code. Test the diagnostic fields across
Agent JSON RPC and sealed journal persistence without a provider call.

Repeat the real 11-second local TLS experiment with the fixed proxy, run
focused tests on Python 3.11 and 3.13, then commit the source and run complete
product CI in a new evidence directory. Bind the resulting image to the exact
commit and tree and run source-signal and cleanup zero-request acceptances.
Preserve the original experiment and historical failed run receipts. Generate
the final evidence index last and verify every hash. Do not start another
formal run: that requires separate authorization and a fresh console baseline.
