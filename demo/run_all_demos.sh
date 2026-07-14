#!/usr/bin/env bash
set -euo pipefail

for script in demo/scripts/*.sh
do
  echo
  echo "######## ${script} ########"
  bash "${script}"
done
