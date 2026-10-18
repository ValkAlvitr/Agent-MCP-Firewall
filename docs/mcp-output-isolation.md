# MCP output isolation

TraceGuard filters tools whose registered descriptions trigger injection detection
out of the `tools/list` response. Clean tools remain discoverable. The response
metadata records `decision: block`, the filtered source IDs in `filtered_tools`,
and tool provenance hashes. Detection evidence sent to the client is redacted so
the filtered instruction is not repeated through an evidence field. Internal
context sources and taints remain available for later policy evaluation and audit.

For `tools/call`, TraceGuard inspects successful results and JSON-RPC error
payloads, including nested values and dictionary keys. If any detection has high
or critical risk, or inspection reaches its scan limit, the proxy withholds the
original payload. The client receives JSON-RPC error `-32003` with:

- `decision: block` and `result_status: withheld`;
- `backend_executed: true` and the backend execution status;
- the trace ID, source IDs, scan-limit status, and redacted detections.

The audit trace retains the redacted execution structure and hashes, source
artifacts, detection spans, and a status such as `completed_result_withheld` or
`failed_result_withheld`. Session taints continue to protect subsequent tool
calls. Clean results preserve their content, structured content, and existing
metadata, with the normal TraceGuard metadata added.

This check runs after the backend handles the call. It prevents exposure of the
detected output to the Agent; it does not undo backend side effects. Withheld
output is not released by retrying an approval, and the proxy does not retry the
backend automatically. Rule matches can also affect legitimate documents that
quote attack instructions; the boundary remains dependent on detector coverage.

This path does not require LiteLLM. Targeted tests use local test MCP backends;
they do not establish that a deployed filesystem MCP service is live.

```bash
python -m unittest tests.test_competition_requirements tests.test_runtime \
  tests.test_mcp_proxy tests.test_mcp_http_ecosystem tests.test_mcp_http
```
