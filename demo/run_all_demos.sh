#!/usr/bin/env bash
set -euo pipefail

# 44_native_agent_sdk_hooks.sh and 45_streamable_http_resilience.sh are offline and run below.
for script in demo/scripts/*.sh
do
  if [ "$(basename "${script}")" = "43_live_third_party_mcp_eval.sh" ]
  then
    echo "SKIP networked demo: ${script}"
    continue
  fi
  echo
  echo "######## ${script} ########"
  bash "${script}"
done
