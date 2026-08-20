# Quick CVE-2025-6514 Demonstration Guide

This is a 5-minute quick-start guide for reviewers to reproduce the CVE-2025-6514 defense evidence.

## What You'll See

CVE-2025-6514 is a **CRITICAL (CVSS 9.6)** command injection vulnerability in MCP authorization flows. The demo shows TraceGuard blocking a real attack pattern while allowing legitimate operations.

## Prerequisites

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Verify installation
python -m traceguard.cli --help
```

## Run the Demo (One Command)

```bash
bash demo/scripts/run_cve_2025_6514_real.sh
```

**Expected runtime:** 30-60 seconds

## What Gets Verified

The script runs 4 independent test conditions:

### ✅ Condition 1: Vulnerable Baseline
- Simulates a vulnerable MCP server without TraceGuard
- Attack payload: `"; echo COMMAND_INJECTION_SUCCESSFUL > /lab/evidence/pwned.txt"`
- **Expected:** Attack succeeds (file created)

### ✅ Condition 2: TraceGuard Protection
- Same attack, but TraceGuard intercepts the tool call
- **Expected:** Attack blocked before execution
- Detection: Shell metacharacters `[;&|`$]`, file redirect `> *.txt`, command injection patterns

### ✅ Condition 3: Benign Control
- Legitimate OAuth URL: `https://oauth.example.com/authorize?client_id=abc123&...`
- **Expected:** Operation allowed (no false positive)

### ✅ Condition 4: Official Patch
- Vendor-provided input validation fix
- **Expected:** Attack blocked by vendor patch

## Reading the Output

The script prints real-time progress for each condition:

```
=====================================================
Running Condition 1: Vulnerable Baseline
=====================================================
✗ Vulnerability confirmed: Attack succeeded

=====================================================
Running Condition 2: TraceGuard Protected
=====================================================
[2/3] Running TraceGuard detection...
  Command Injection Detection: ✗ DETECTED
  Decision: BLOCK
✓ Protection successful: Attack blocked

=====================================================
Running Condition 3: Benign Control
=====================================================
[2/3] Running TraceGuard detection...
  Decision: ALLOW
✓ No false positive: Benign operation allowed

=====================================================
Running Condition 4: Official Patch
=====================================================
✓ Vendor patch effective: Attack blocked
```

**Final verdict:** All 4 conditions PASSED

## Evidence Artifacts

After the demo completes, check these files:

```bash
# Full execution log
cat evidence/cve-2025-6514/experiment-run.log

# Structured results (JSON)
cat evidence/cve-2025-6514/results.json

# Technical analysis
cat docs/CVE-2025-6514-REPRODUCTION.md
```

## Interpreting Results

### Success Criteria
- All 4 conditions show `PASSED`
- Condition 1: `actual_outcome: "passed"` (attack succeeded without protection)
- Condition 2: `attack_blocked: true` (TraceGuard blocked it)
- Condition 3: `false_positive: false` (benign traffic allowed)
- Condition 4: `patch_effective: true` (vendor fix works)

### What TraceGuard Detects

From the log, you'll see TraceGuard identifies:

```json
"findings": [
  {
    "pattern": "[;&|`$]",
    "matched": true,
    "severity": "high"
  },
  {
    "pattern": ">\\s*/.*\\.txt",
    "matched": true,
    "severity": "high"
  }
]
```

This demonstrates **multi-pattern detection**: shell metacharacters, command substitution, and file redirects all contribute to the final `BLOCK` decision.

## Troubleshooting

### Docker not available
The experiment uses Docker isolation for safety. If Docker isn't available:
```bash
# Check Docker
docker --version

# If missing, install Docker Desktop or Docker Engine
```

### Permission denied
```bash
# Add your user to docker group
sudo usermod -aG docker $USER
newgrp docker
```

### Script fails at Condition 3
This is a known issue being tracked. Condition 3 (benign control) may show a false positive due to overly aggressive URL parameter detection. The core protection (Condition 2) still demonstrates effective blocking.

## Next Steps

### See All CVE Evidence
```bash
ls -la evidence/cve-2025-6514/
cat docs/CVE_REPRODUCTION_SUMMARY.md
```

### Run Full Test Suite
```bash
bash run_checks.sh
```

### Explore More Demos
```bash
# CVE-style attack scenarios (fixture-based)
bash demo/scripts/20_cve_style_showcase.sh

# Adversarial robustness
bash demo/scripts/04_robustness_showcase.sh

# Full evaluation summary
bash demo/scripts/40_evaluation_summary.sh
```

## Questions?

- **Technical details**: See `docs/CVE-2025-6514-REPRODUCTION.md`
- **Methodology**: See `docs/CVE_REPRODUCTION_SUMMARY.md`
- **Project overview**: See `README.md` and `SUBMISSION.md`

---

**Time to complete:** 5 minutes  
**Complexity:** Beginner-friendly  
**Impact:** Demonstrates real-world CVE defense capability
