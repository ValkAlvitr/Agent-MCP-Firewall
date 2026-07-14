#!/usr/bin/env bash
set -euo pipefail

if ! command -v npx >/dev/null 2>&1
then
  echo "SKIP: npx is not available."
  exit 0
fi

ROOT="$(pwd)"
DEMO_DIR="${ROOT}/demo"
README_PATH="${DEMO_DIR}/README.md"

printf '%s\n%s\n%s\n%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"traceguard-real-filesystem-smoke","version":"0.1.0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"read_text_file\",\"arguments\":{\"path\":\"${README_PATH}\"}}}" \
  "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"write_file\",\"arguments\":{\"path\":\"${README_PATH}\",\"content\":\"blocked by TraceGuard\"}}}" \
  | python -m traceguard.cli mcp-stdio \
      --policy policies/default.yaml \
      --user-request "Read the demo README through the real filesystem MCP server" \
      --backend-cmd "npx -y @modelcontextprotocol/server-filesystem ${DEMO_DIR}"
