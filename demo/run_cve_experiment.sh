#!/usr/bin/env bash
# CVE Experiment Runner with automatic PYTHONPATH setup
# Usage: ./run_cve_experiment.sh CVE-2025-6514

set -euo pipefail

# Get script directory and project root
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Set PYTHONPATH
export PYTHONPATH="${PYTHONPATH:-}:${PROJECT_ROOT}"

# Run the Python script
python3 "${PROJECT_ROOT}/demo/run_single_cve_experiment.py" "$@"
