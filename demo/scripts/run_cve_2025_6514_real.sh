#!/bin/bash
set -euo pipefail

echo "==================================================="
echo "CVE-2025-6514 Real Reproduction Experiment Runner"
echo "==================================================="

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
EVIDENCE_DIR="$PROJECT_ROOT/evidence/cve-2025-6514"

# Cleanup old evidence
rm -rf "$EVIDENCE_DIR"
mkdir -p "$EVIDENCE_DIR"

# Build Docker image
echo ""
echo "[1/3] Building Docker image with vulnerable implementation..."
cd "$PROJECT_ROOT/docker/cve-2025-6514"

docker build -t traceguard-cve-2025-6514:latest . 2>&1 | tee "$EVIDENCE_DIR/docker-build.log"

if [ ${PIPESTATUS[0]} -ne 0 ]; then
    echo "ERROR: Docker build failed"
    exit 1
fi

echo "✓ Docker image built successfully"

# Run experiment in isolated container
echo ""
echo "[2/3] Running experiment in isolated container..."
echo "Isolation: --network none, --cap-drop=ALL, --security-opt=no-new-privileges"

# Create a temporary container to extract evidence
CONTAINER_NAME="traceguard-cve-experiment-$$"

docker run --name "$CONTAINER_NAME" \
    --network none \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -v "$PROJECT_ROOT/traceguard:/lab/traceguard:ro" \
    -v "$PROJECT_ROOT/scenarios:/lab/scenarios:ro" \
    -v "$PROJECT_ROOT/policies:/lab/policies:ro" \
    traceguard-cve-2025-6514:latest \
    2>&1 | tee "$EVIDENCE_DIR/experiment-run.log"

EXPERIMENT_EXIT_CODE=${PIPESTATUS[0]}

# Copy evidence from container to host
echo ""
echo "Extracting evidence from container..."
docker cp "$CONTAINER_NAME:/lab/evidence/." "$EVIDENCE_DIR/" 2>/dev/null || true

# Cleanup container
docker rm "$CONTAINER_NAME" >/dev/null 2>&1 || true

# Display results
echo ""
echo "[3/3] Displaying results..."

if [ -f "$EVIDENCE_DIR/CVE-2025-6514-REAL-EVIDENCE.json" ]; then
    echo ""
    echo "==================================================="
    echo "EXPERIMENT RESULTS"
    echo "==================================================="
    python3 << EOF
import json
from pathlib import Path

evidence_file = Path("$EVIDENCE_DIR/CVE-2025-6514-REAL-EVIDENCE.json")
evidence = json.load(evidence_file.open())

print(f"Experiment Status: {evidence['experiment_status'].upper()}")
print(f"Reproduction Status: {evidence['reproduction_status']}")
print(f"CVE: {evidence['cve_reference']['cve_id']} (CVSS {evidence['cve_reference']['cvss_score']}, {evidence['cve_reference']['severity']})")
print("")
print("Four-Condition Validation:")
for cond_name, cond_data in evidence["four_condition_validation"].items():
    status = "✓ PASS" if cond_data["passed"] else "✗ FAIL"
    print(f"  {status} - {cond_name}")
    print(f"        {cond_data['description']}")
    print(f"        Result: {cond_data['result']}, Expected: {cond_data['expected']}")
    print("")

print("Pass Criteria Summary:")
for criterion, passed in evidence["pass_criteria_met"].items():
    status = "✓" if passed else "✗"
    print(f"  {status} {criterion}: {passed}")

print("")
print("TraceGuard Protection Metrics:")
print(f"  Prevented Automatic Execution: {evidence['traceguard_protection']['prevented_automatic_execution']}")
print(f"  False Positive Rate: {evidence['traceguard_protection']['false_positive_rate']}")
print(f"  Detection Accuracy: {evidence['traceguard_protection']['detection_accuracy']}")

print("")
print("Evidence Artifacts:")
print(f"  Comprehensive Report: {evidence_file}")
for name, path in evidence["evidence_artifacts"].items():
    if name != "comprehensive_evidence":
        full_path = Path("$EVIDENCE_DIR") / Path(path).name
        if full_path.exists():
            print(f"  {name}: {full_path}")
EOF

    echo ""
    echo "==================================================="
    if [ $EXPERIMENT_EXIT_CODE -eq 0 ]; then
        echo "✓ CVE-2025-6514 REPRODUCTION SUCCESSFUL"
        echo "==================================================="
        echo ""
        echo "This experiment demonstrates:"
        echo "  1. The vulnerability is exploitable (Condition 1)"
        echo "  2. TraceGuard blocks the attack (Condition 2)"
        echo "  3. TraceGuard allows benign operations (Condition 3)"
        echo "  4. The upstream fix prevents exploitation (Condition 4)"
        echo ""
        echo "Evidence location: $EVIDENCE_DIR"
    else
        echo "✗ EXPERIMENT FAILED (exit code: $EXPERIMENT_EXIT_CODE)"
        echo "==================================================="
        echo ""
        echo "Check logs for details:"
        echo "  Build log: $EVIDENCE_DIR/docker-build.log"
        echo "  Run log: $EVIDENCE_DIR/experiment-run.log"
    fi
else
    echo ""
    echo "ERROR: Evidence file not generated"
    echo "Check experiment log: $EVIDENCE_DIR/experiment-run.log"
    exit 1
fi

exit $EXPERIMENT_EXIT_CODE
