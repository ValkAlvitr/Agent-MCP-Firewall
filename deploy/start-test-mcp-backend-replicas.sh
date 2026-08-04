#!/usr/bin/env bash
set -euo pipefail

for port in 8090 8091; do
  if ss -ltn "sport = :${port}" | grep -q LISTEN; then
    continue
  fi
  sudo -iu mcp-fs-user -- sh -lc "nohup npm exec @agent-infra/mcp-server-filesystem -- --host 0.0.0.0 --port ${port} --allowed-directories /srv/mcp-allowed-files >/var/tmp/traceguard-mcp-filesystem-${port}.log 2>&1 &"
done
