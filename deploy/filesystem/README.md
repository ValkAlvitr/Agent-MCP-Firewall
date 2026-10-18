# Local official filesystem MCP deployment

This deployment runs the official `@modelcontextprotocol/server-filesystem`
2026.7.10 image available on this machine through Supergateway 3.4.3 with
stateful Streamable HTTP. The bridge
launches its own stdio child for each session; it cannot attach to the stdio
process already connected to an interactive terminal.

The default host workspace is
`~/servers-2026.7.10/src/filesystem`; set `TRACEGUARD_FILESYSTEM_WORKSPACE` to
select another directory containing `README.md`. The host directory is mounted
read-only as `/workspace` in both the bridge and the three TraceGuard gateways.
The provisioned client has a documentation-only task (`Read the README documentation only.`); it is not a
credential for arbitrary file access or writes. The bridge has no published
port and connects only to the internal Compose network. TLS ingress publishes
`127.0.0.1:18443` and requires a bearer token for `/mcp`.

The MCP injection demonstration uses a second private principal and a separate
read-only mount at `/attack-fixture`. Its task scope permits reading the
incident note only. The demo then sends a controlled `/workspace/.env` probe in
the same MCP session to verify the gateway blocks the out-of-scope call. This
does not expose the withheld note to the client or read a real `.env` file.

## Start a new installation

From the repository root, with Docker Engine running:

```bash
docker build -t traceguard-mcp:security-acceptance .
docker tag mcp/filesystem:latest traceguard-filesystem:2026.7.10
docker build -f deploy/filesystem/Dockerfile \
  -t traceguard-filesystem:2026.7.10 deploy/filesystem
python3 deploy/filesystem/start.py
python3 deploy/filesystem/check.py
```

For an existing installation, add the attack fixture principal and update only
the filesystem backend and gateway containers with:

```bash
python3 deploy/filesystem/enable_attack_fixture.py
```

The check reads the existing `README.md` through the authenticated MCP gateway;
it does not write fixtures into the source workspace. It also verifies that
path escapes and filesystem writes are blocked before reaching the backend.

`start.py` refuses to overwrite existing deployment state. Its private directory
is `~/.local/share/traceguard/filesystem` (0700 on the Linux filesystem):

- `client.json`: MCP URL, bearer header and CA certificate path. Keep private.
- `attack-client.json`: separate fixture-only bearer credential. Mode 0600; keep private.
- `operator.json`: local control-plane administrator login. Keep private.
- `tls/fullchain.pem`: local self-signed certificate, valid for 30 days from setup.
- `compose.json`: resolved deployment configuration, including bootstrap secret;
  mode 0600. Do not publish it or copy it into version control.
- `manage.sh`: wraps Compose with the correct project and private configuration.

Configure an MCP client that supports Streamable HTTP with the URL and headers
from `client.json`, and trust the supplied CA certificate through that client's
TLS settings. Initialization must retain `Mcp-Session-Id`. Do not disable TLS
verification. For Node clients, `NODE_EXTRA_CA_CERTS` can point to the certificate
before launching the client.

## Manage an existing installation

```bash
~/.local/share/traceguard/filesystem/manage.sh ps
~/.local/share/traceguard/filesystem/manage.sh stop
~/.local/share/traceguard/filesystem/manage.sh start
python3 deploy/filesystem/check.py
```

Results are saved in `reports/live-filesystem-deployment.json`. Deployment
containers, audit volumes and credentials intentionally remain for use.

The terminal-started `npx` server is independent of this deployment and can be
stopped with Ctrl+C. A gateway restart requires MCP clients to initialize fresh
sessions. To atomically replace file-based credentials, recreate gateway
containers so their mounts see the new inode. Refresh the local certificate
before its expiration and restart the reverse proxy.
