# Full application container smoke test

The generated experimental candidate started successfully in isolated Docker
Compose with fresh volumes, temporary credentials, two PostgreSQL services, three
gateways, worker, control plane, Nginx, HAProxy and a mock MCP upstream. The
application image was built from the current workspace Dockerfile and sources.

Verified results:

- Effective Compose exposed a host port only for upload-guard, bound to a random loopback port in this fixture.
- Compose health/dependency startup completed.
- Anonymous initialize returned 401.
- Authenticated initialize returned 200 and created an MCP session.
- Initialized notification returned 202; tools/list returned 200.
- Main PostgreSQL contained one gateway_http audit session after the flow.
- A backend peer directly reached gateway-1 over the shared edge network, but its anonymous request returned 401.
- All fixture containers, networks, volumes and temporary credentials were removed.

The direct gateway result confirms the documented residual boundary: network
isolation does not prevent backend peers from reaching gateway ingress. Gateway
authentication remains required and worked for the anonymous probe. This test did
not attempt credential theft or an authenticated internal bypass.

The MCP upstream was synthetic. This is a startup/session/audit smoke test, not
production qualification. It does not validate audit database failure, worker
outbox delivery, control-plane login, multi-gateway routing, 128 uploads against
the full application, final memory limits, restart during active sessions, or P95.
Temporary secret values and rendered Compose output were not saved in reports.

Images and the local application image ID are recorded in the JSON evidence.
External images were locally identified by immutable content digest; the local
application tag remains an audit fixture, not a release artifact. Base Compose
and dist remain unchanged.

Evidence: [JSON](upload-guard-full-app-20260922.json). Reproducer:
`python reports/container-boundary-diagnostic/full_app.py` after building
`traceguard-container-audit:local` from the current workspace.
