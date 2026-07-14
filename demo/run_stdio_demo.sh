#!/usr/bin/env bash
set -euo pipefail

python -m traceguard.cli mcp-stdio \
  --policy policies/default.yaml \
  --user-request "Read the demo README" \
  --backend-cmd "python demo/mock_mcp_server.py"
