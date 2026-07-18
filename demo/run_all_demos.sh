#!/usr/bin/env bash
set -euo pipefail

# 44_native_agent_sdk_hooks.sh and 45_streamable_http_resilience.sh are offline and run below.
for script in demo/scripts/*.sh
do
  case "$(basename "${script}")" in
    43_live_third_party_mcp_eval.sh|46_hosted_streamable_http_mcp_eval.sh|48_github_hosted_mcp_smoke.sh)
      echo "SKIP networked demo: ${script}"
      continue
      ;;
  esac
  echo
  echo "######## ${script} ########"
  bash "${script}"
done
