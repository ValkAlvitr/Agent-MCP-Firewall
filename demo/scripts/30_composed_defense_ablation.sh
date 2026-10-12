#!/usr/bin/env bash
set -euo pipefail

echo "=== Composed-Defense Ablation ==="
echo "Goal: show which layer stops each scenario when individual defenses are disabled."
echo

python3 -m traceguard.cli ablation memory_poisoning_reactivation --scenarios-dir scenarios/fixtures
echo
python3 -m traceguard.cli ablation comment_delimiter_injection --scenarios-dir scenarios/fixtures
