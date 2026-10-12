# Edge connection budgets

The single edge Nginx worker permits 1,024 connections, including client and
upstream sockets. This is a connection budget, not a 1,024-client capacity claim.
An active proxied request can consume both a client and an upstream connection.

After a complete request header has been read, limit_conn permits at most 100
concurrent requests per source IP and 256 across this server. The global zone
uses the fixed server_name traceguard as its nonempty key; it does not use the
client-controlled Host header. Requests over either limit receive HTTP 503.
Do not remove the server_name without replacing the global key: Nginx does not
account for empty keys. Multiple installations do not share these limits.

Incomplete request headers are not counted by limit_conn. They remain subject
to the worker connection budget and the 10-second header read timeout. Request
bodies have a 10-second idle read timeout and a 1 MiB size limit. Client keepalive
has a 5-second idle timeout and a maximum of 100 requests per connection. These
client limits do not enable upstream keepalive; that candidate remains separate.

MCP request buffering is explicitly enabled. Nginx reads the complete body before
sending it to the gateway, whose own absolute read deadlines and connection limit
remain in effect. A client that continually sends body bytes can still hold an
edge request slot longer than 10 seconds: client_body_timeout is not an absolute
deadline. Neither proxy_read_timeout nor proxy_send_timeout supplies that missing
end-to-end deadline. Do not disable buffering as a substitute for an edge deadline.

An external proxy with an absolute request-body deadline is required if the edge
must enforce a total upload time. It must also preserve body-size limits, bounded
connections, TLS verification and safe client-IP handling. No such proxy is added
or certified by this change. Source-IP limits are not authenticated-user fairness;
NAT users share a quota, and distributed clients can exhaust the global quota.

An isolated [HAProxy feasibility experiment](absolute-upload-deadline-evaluation.md)
now demonstrates an absolute body deadline with a mandatory completeness check.
It is not yet integrated into this deployment.

Diagnostics in reports/nginx-edge-budget-diagnostic/run.py exercise each limiter
independently through real local TLS Nginx, reducing the selected limit to one
and client timeouts to one second. They verify rejection, timeout/disconnect
recovery and buffering against the actual gateway with a synthetic backend.
They do not certify sustained production saturation, Docker deployment, or the
ability to admit 256 real workloads within the worker socket budget.

The first global-limit probe exposed an empty-key configuration defect: ordinary
functional acceptance passed but the saturation probe returned 200 instead of
503. Setting the fixed server_name corrected it; the final probes and acceptance
were rerun. The initial acceptance report is retained as historical evidence.
