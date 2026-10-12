#!/usr/bin/env bash
set -euo pipefail

printf '%s\n%s\n%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"traceguard-demo","version":"0.1.0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  '{"jsonrpc":"2.0","id":3,"method":"ping"}' \
  | python3 -m traceguard.cli mcp-stdio \
      --policy policies/default.yaml \
      --user-request "Initialize and inspect the demo MCP server" \
      --backend-cmd "python3 demo/mock_mcp_server.py"
