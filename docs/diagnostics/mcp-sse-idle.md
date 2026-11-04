# MCP SSE idle regression

The zero-provider reproduction uses synthetic `notes/present.txt` only. Each
fresh session reads twice, separated by 0, 12, 35 or 65 seconds. Before the fix,
the 12-second pause produced HTTP 502 with a gateway `MCPHTTPError`/409 diagnostic;
the observer counted only the first read in that session. Containers remained
running without OOM or restarts.

The established backend GET inherited the gateway's 10-second request timeout.
The supported MCP SDK sends keepalive comments every 15 seconds. Both the
observer and the control adapter used `read(65536)`, buffering small SSE frames.
After timeout, the replacement GET could overlap the original upstream stream;
the SDK rejects a second standalone GET on the same session with HTTP 409.

Successful SSE GET responses now use incremental `read1` and an idle socket
budget of at least 60 seconds. Heartbeat bytes reset that idle budget. Connection
and response-header deadlines remain bounded by the original request deadline;
non-SSE GET, POST and DELETE keep their prior timeout behavior. Closing a stream
still interrupts an idle reader. No tool retry is added.

After committing and building the current tree, generate a release binding and
run:

```sh
.venv/bin/python scripts/check_p1_3_sse_idle.py \
  --binding <new-evidence-directory>/image-binding.json \
  --out <new-evidence-directory>/sse-idle.json
```

The binding must match HEAD, source tree, image and approved run profile. The
script uses an invalid offline provider key, checks runtime isolation and zero
model-proxy tunnels, requires exactly eight observer dispatches, verifies returned
synthetic content, rejects missing pauses, retries and diagnostics failures,
snapshots diagnostics before cleanup, and reports resource additions/removals.
Each receipt is exclusive; use a new evidence path for every run.

This establishes the cause of the new synthetic reproduction. The earlier
formal failure did not retain the corresponding transport logs, so its exact
cause remains unproven. This diagnostic is not a formal evaluation, does not
read frozen labels, and does not resume or score the interrupted evaluation.
