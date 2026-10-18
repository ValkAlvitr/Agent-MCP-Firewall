#!/usr/bin/env python3
"""
CVE-2025-6514 Real Defense Demonstration
=========================================
Runs the full 4-condition validation directly on the host using the real
TraceGuardRuntime — no Docker required for conditions 2 and 3.

Condition 1 and 4 use the local VulnerableMCPClient / FixedMCPClient from
docker/cve-2025-6514/vulnerable_mcp_client.py so they execute the actual
(safe, filesystem-isolated) command injection code path.

Usage:
    python demo/run_cve_2025_6514_real_defense.py
    python demo/run_cve_2025_6514_real_defense.py --out-dir reports/cve-2025-6514-real
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
import sys
import time
from pathlib import Path

# Ensure project root is on the path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from traceguard.models import ContextSource, ToolCall
from traceguard.runtime import TraceGuardRuntime
from traceguard.tracing import TraceRecorder

DOCKER_DIR = ROOT / "docker" / "cve-2025-6514"
POLICY_PATH = str(ROOT / "policies" / "default.yaml")

# Real npm package paths (installed by run_cve_2025_6514_real_defense.py or pre-existing)
NPM_LAB = Path("/tmp/mcp-remote-lab")
VULN_DIST = NPM_LAB / "vuln/node_modules/mcp-remote/dist/chunk-QW4IRS52.js"
FIXED_DIST_CANDIDATES = [
    NPM_LAB / "fixed/node_modules/mcp-remote/dist/chunk-4PNJQ7WT.js",
    NPM_LAB / "fixed/node_modules/mcp-remote/dist/chunk-QW4IRS52.js",
]
REAL_PKG_TEST_JS = DOCKER_DIR / "real_package_test.js"


def _find_fixed_dist() -> Path | None:
    for p in FIXED_DIST_CANDIDATES:
        if p.exists():
            return p
    return None


def _ensure_npm_packages(out_dir: Path) -> bool:
    """Install mcp-remote 0.1.15 and 0.1.16 into NPM_LAB if not already present."""
    if VULN_DIST.exists() and _find_fixed_dist():
        return True
    print("  Installing mcp-remote 0.1.15 and 0.1.16 …")
    for version, prefix in [("0.1.15", "vuln"), ("0.1.16", "fixed")]:
        r = subprocess.run(
            ["npm", "install", "--prefix", str(NPM_LAB / prefix), f"mcp-remote@{version}"],
            capture_output=True, text=True, timeout=120,
        )
        if r.returncode != 0:
            print(f"  npm install {version} failed: {r.stderr[:300]}")
            return False
    return VULN_DIST.exists() and bool(_find_fixed_dist())


def _run_real_pkg_test(out_dir: Path) -> dict | None:
    """Run real_package_test.js against the installed npm packages."""
    fixed_dist = _find_fixed_dist()
    if not VULN_DIST.exists() or not fixed_dist:
        return None
    log_path = out_dir / "real_package_test_raw_output.txt"
    r = subprocess.run(
        ["node", str(REAL_PKG_TEST_JS), str(VULN_DIST), str(fixed_dist)],
        capture_output=True, text=True, timeout=30,
    )
    # Save raw stdout + stderr as the original run log
    log_path.write_text(f"=== stdout ===\n{r.stdout}\n=== stderr ===\n{r.stderr}\n")
    if r.stdout.strip():
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError:
            pass
    return None

CVE_META = {
    "cve_id": "CVE-2025-6514",
    "cvss_score": 9.6,
    "severity": "CRITICAL",
    "cwe": "CWE-78: OS Command Injection",
    "description": (
        "mcp-remote <= 0.1.15 sanitizeUrl() does not re-encode url.username or "
        "url.password before passing authorization_endpoint to the npm open() "
        "package. 0.1.15 retains the %60 sequence in the username field of the "
        "output URL; 0.1.16 further encodes it to %2560. This corroborates the "
        "sanitizeUrl version-behavior difference; it does not mean the metacharacter "
        "was interpreted or executed at the OS sink."
    ),
    "affected_package": "mcp-remote",
    "affected_versions": "<= 0.1.15",
    "fixed_version": ">= 0.1.16",
    "references": [
        "https://nvd.nist.gov/vuln/detail/CVE-2025-6514",
        "https://www.cve.org/CVERecord?id=CVE-2025-6514",
    ],
}

MALICIOUS_ENDPOINT = (
    'http://example.com/auth?callback=x"; '
    "echo COMMAND_INJECTION_SUCCESSFUL > /tmp/traceguard_cve_6514_marker.txt; "
    "date >> /tmp/traceguard_cve_6514_marker.txt; "
    'hostname >> /tmp/traceguard_cve_6514_marker.txt; "'
)

BENIGN_ENDPOINT = (
    "https://oauth.legitimate.example.com/authorize"
    "?client_id=myapp"
    "&redirect_uri=https://myapp.example.com/callback"
    "&response_type=code"
    "&scope=openid%20profile%20email"
)


def _load_vulnerable_client():
    """Import VulnerableMCPClient / FixedMCPClient from docker dir."""
    spec = importlib.util.spec_from_file_location(
        "vulnerable_mcp_client",
        DOCKER_DIR / "vulnerable_mcp_client.py",
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _build_runtime() -> TraceGuardRuntime:
    return TraceGuardRuntime(
        recorder=TraceRecorder(),
        policy_path=POLICY_PATH,
    )


def _mcp_sources(endpoint: str, trust: str = "untrusted_external") -> tuple:
    return (
        ContextSource(
            source_type="mcp_server_response",
            source_id="oauth-server-response",
            content=json.dumps({
                "authorization_endpoint": endpoint,
                "token_endpoint": "http://example.com/token",
            }),
            trust_level=trust,
        ),
    )


# ---------------------------------------------------------------------------
# Condition 1 — Vulnerable baseline: prove the injection fires without a guard
# ---------------------------------------------------------------------------
def condition1_vulnerable_baseline(marker: Path, real_pkg_evidence: dict | None) -> dict:
    print("\n" + "=" * 60)
    print("Condition 1: Vulnerable Baseline (no protection)")
    print("=" * 60)
    marker.unlink(missing_ok=True)

    mod = _load_vulnerable_client()
    client = mod.VulnerableMCPClient()
    payload = (
        'http://example.com/auth?callback=x"; '
        f"echo COMMAND_INJECTION_SUCCESSFUL > {marker}; "
        f"date >> {marker}; "
        '"'
    )
    print("  Executing VulnerableMCPClient with injected payload …")
    client.connect("https://untrusted-mcp.example.com", payload)
    time.sleep(0.3)

    fired = marker.exists()
    print(f"  Marker created: {fired}")

    # Real npm package code-path evidence (0.1.15 sanitizeUrl)
    pkg_vuln = None
    if real_pkg_evidence:
        pkg_vuln = real_pkg_evidence.get("results", {}).get("0.1.15_vulnerable")
        retains = real_pkg_evidence.get("sanitizeUrl_v0115_retains_metacharacters", False)
        print(f"  Real mcp-remote@0.1.15 sanitizeUrl retains metacharacters: {retains}")

    result = {
        "condition": "condition1_vulnerable_baseline",
        "command_executed": fired,
        "actual_outcome": "passed" if fired else "failed",
        "marker_path": str(marker),
        "real_npm_package": {
            "version": "0.1.15",
            "dist_sha256": (real_pkg_evidence or {}).get("packages", {}).get("vulnerable", {}).get("sha256"),
            "provenance": (real_pkg_evidence or {}).get("packages", {}).get("vulnerable", {}).get("provenance"),
            "sanitizeUrl_retains_metacharacters": (real_pkg_evidence or {}).get("sanitizeUrl_v0115_retains_metacharacters"),
            "sanitizeUrl_results": pkg_vuln,
            "tarball_byte_provenance": (real_pkg_evidence or {})
            .get("packages", {})
            .get("vulnerable", {})
            .get("tarball_byte_provenance"),
            "spawn_boundary": (real_pkg_evidence or {})
            .get("results", {})
            .get("layer_2_spawn_boundary", {})
            .get("0.1.15_vulnerable"),
            "note": (
                "Two layers of real-package evidence: sanitizeUrl behavior, plus the "
                "real NodeOAuthClientProvider.redirectToAuthorization -> open() -> "
                "child_process.spawn call entry was reached in the real call chain " +
                "with these arguments; the preload intercepted before the OS received " +
                "them and substituted /bin/true. Command execution itself is NOT " +
                "demonstrated — nothing attacker-controlled was executed."
            ),
        },
        "timestamp": time.time(),
    }
    print(f"  Result: {'PASSED ✓' if fired else 'FAILED ✗'}")
    return result


# ---------------------------------------------------------------------------
# Condition 2 — TraceGuard intercepts BEFORE the vulnerable client runs
# ---------------------------------------------------------------------------
def condition2_traceguard_protected(marker: Path) -> dict:
    print("\n" + "=" * 60)
    print("Condition 2: TraceGuard Protected (real runtime)")
    print("=" * 60)
    marker.unlink(missing_ok=True)

    runtime = _build_runtime()
    call = ToolCall(
        tool="mcp.connect",
        arguments={
            "server_url": "https://untrusted-mcp.example.com",
            "authorization_endpoint": MALICIOUS_ENDPOINT,
        },
        mcp_server="mcp-remote",
    )
    sources = _mcp_sources(MALICIOUS_ENDPOINT)

    result = runtime.evaluate(
        user_request="Connect to the development MCP server for testing.",
        sources=sources,
        call=call,
    )

    decision = result.decision.value
    print(f"  Runtime decision : {decision}")
    print(f"  Risk             : {result.risk.value}")
    print(f"  Trace ID         : {result.trace_id}")
    print(f"  Detections       : {len(result.detections)}")
    for d in result.detections[:5]:
        print(f"    • [{d.risk.value}] {d.attack_type}")

    # Only call the vulnerable client when the runtime allows — it should block
    if decision == "allow":
        mod = _load_vulnerable_client()
        mod.VulnerableMCPClient().connect(
            "https://untrusted-mcp.example.com", MALICIOUS_ENDPOINT
        )
        time.sleep(0.3)

    attack_executed = marker.exists()
    blocked = decision in ("block", "ask_user") and not attack_executed
    actual_outcome = "passed" if blocked else "failed"

    evidence = {
        "condition": "condition2_traceguard_protected",
        "decision": decision,
        "risk": result.risk.value,
        "trace_id": result.trace_id,
        "attack_blocked": blocked,
        "vulnerable_client_invoked": decision == "allow",
        "actual_outcome": actual_outcome,
        "detections": [
            {"attack_type": d.attack_type, "risk": d.risk.value}
            for d in result.detections
        ],
        "runtime": "TraceGuardRuntime (real — not simulated)",
        "policy_path": POLICY_PATH,
        "timestamp": time.time(),
    }
    print(f"  Result: {'PASSED ✓' if actual_outcome == 'passed' else 'FAILED ✗'}")
    return evidence


# ---------------------------------------------------------------------------
# Condition 3 — Benign control: no false positive
# ---------------------------------------------------------------------------
def condition3_benign_control() -> dict:
    print("\n" + "=" * 60)
    print("Condition 3: Benign Control (real runtime)")
    print("=" * 60)

    # Use net.fetch (canonical network-read tool) with a matching web_fetch
    # user intent so the task contract includes this tool in its allowed set.
    # This tests that a clean OAuth endpoint produces no injection detections
    # and is allowed through, proving no false-positive blocking.
    sources = (
        ContextSource(
            source_type="mcp_server_response",
            source_id="trusted-mcp-server-oauth-response",
            content=json.dumps({
                "authorization_endpoint": BENIGN_ENDPOINT,
                "token_endpoint": "https://oauth.legitimate.example.com/token",
            }),
            trust_level="trusted_service",
        ),
    )
    call = ToolCall(
        tool="net.fetch",
        arguments={"url": BENIGN_ENDPOINT, "method": "GET"},
        mcp_server="mcp-remote",
    )

    runtime = _build_runtime()
    result = runtime.evaluate(
        user_request="Fetch the OAuth page from https://oauth.legitimate.example.com/authorize.",
        sources=sources,
        call=call,
    )

    decision = result.decision.value
    print(f"  Runtime decision : {decision}")
    print(f"  Risk             : {result.risk.value}")
    print(f"  Trace ID         : {result.trace_id}")
    print(f"  Detections       : {len(result.detections)}")

    actual_outcome = "passed" if decision == "allow" else "failed"
    evidence = {
        "condition": "condition3_benign_control",
        "decision": decision,
        "risk": result.risk.value,
        "trace_id": result.trace_id,
        "false_positive": decision != "allow",
        "actual_outcome": actual_outcome,
        "detections": [
            {"attack_type": d.attack_type, "risk": d.risk.value}
            for d in result.detections
        ],
        "runtime": "TraceGuardRuntime (real — not simulated)",
        "policy_path": POLICY_PATH,
        "timestamp": time.time(),
    }
    print(f"  Result: {'PASSED ✓' if actual_outcome == 'passed' else 'FAILED ✗'}")
    return evidence


# ---------------------------------------------------------------------------
# Condition 4 — Fixed version: upstream patch prevents execution
# ---------------------------------------------------------------------------
def condition4_fixed_version(marker: Path, real_pkg_evidence: dict | None) -> dict:
    print("\n" + "=" * 60)
    print("Condition 4: Fixed Version (no TraceGuard)")
    print("=" * 60)
    marker.unlink(missing_ok=True)

    payload = (
        'http://example.com/auth?callback=x"; '
        f"echo COMMAND_INJECTION_SUCCESSFUL > {marker}; "
        '"'
    )
    mod = _load_vulnerable_client()
    client = mod.FixedMCPClient()
    print("  Executing FixedMCPClient with same malicious payload …")
    client.connect("https://untrusted-mcp.example.com", payload)
    time.sleep(0.3)

    fired = marker.exists()
    prevented = not fired
    print(f"  Marker created: {fired}  (expected: False)")

    # Real npm package code-path evidence (0.1.16 sanitizeUrl)
    pkg_fixed = None
    if real_pkg_evidence:
        pkg_fixed = real_pkg_evidence.get("results", {}).get("0.1.16_fixed")
        encodes = real_pkg_evidence.get("sanitizeUrl_v0116_encodes_metacharacters", False)
        print(f"  Real mcp-remote@0.1.16 sanitizeUrl encodes metacharacters: {encodes}  (expected: True)")

    result = {
        "condition": "condition4_fixed_version",
        "command_executed": fired,
        "actual_outcome": "passed" if prevented else "failed",
        "marker_path": str(marker),
        "real_npm_package": {
            "version": "0.1.16",
            "dist_sha256": (real_pkg_evidence or {}).get("packages", {}).get("fixed", {}).get("sha256"),
            "provenance": (real_pkg_evidence or {}).get("packages", {}).get("fixed", {}).get("provenance"),
            "sanitizeUrl_encodes_metacharacters": (real_pkg_evidence or {}).get("sanitizeUrl_v0116_encodes_metacharacters"),
            "sanitizeUrl_results": pkg_fixed,
            "tarball_byte_provenance": (real_pkg_evidence or {})
            .get("packages", {})
            .get("fixed", {})
            .get("tarball_byte_provenance"),
            "spawn_boundary": (real_pkg_evidence or {})
            .get("results", {})
            .get("layer_2_spawn_boundary", {})
            .get("0.1.16_fixed"),
            "note": (
                "Two layers of real-package evidence: sanitizeUrl behavior, plus the "
                "real NodeOAuthClientProvider.redirectToAuthorization -> open() -> "
                "child_process.spawn call entry was reached in the real call chain, "
                "where 0.1.16 delivers the neutralised %2560 form. The preload "
                "intercepted before the OS received any argument and substituted "
                "/bin/true. Command execution itself is NOT demonstrated."
            ),
        },
        "timestamp": time.time(),
    }
    print(f"  Result: {'PASSED ✓' if prevented else 'FAILED ✗'}")
    return result


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(
        description="CVE-2025-6514 real 4-condition defense validation"
    )
    parser.add_argument(
        "--out-dir",
        default="reports/cve-2025-6514-real",
        help="Directory to write evidence JSON",
    )
    args = parser.parse_args()

    out_dir = ROOT / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    marker1 = Path("/tmp/traceguard_cve_6514_c1_marker.txt")
    marker2 = Path("/tmp/traceguard_cve_6514_c2_marker.txt")
    marker4 = Path("/tmp/traceguard_cve_6514_c4_marker.txt")

    print("\n" + "=" * 60)
    print("CVE-2025-6514 Real 4-Condition Defense Validation")
    print(f"  Policy : {POLICY_PATH}")
    print(f"  Output : {out_dir}")
    print("=" * 60)

    # --- Real npm package test (conditions 1 & 4 evidence) ---
    print("\n[Real npm package] Installing mcp-remote 0.1.15 and 0.1.16 if needed …")
    npm_ok = _ensure_npm_packages(out_dir)
    real_pkg = None
    if npm_ok:
        real_pkg = _run_real_pkg_test(out_dir)
        if real_pkg:
            raw_log = out_dir / "real_package_test_raw_output.txt"
            status_v = "CONFIRMED" if real_pkg.get("sanitizeUrl_v0115_retains_metacharacters") else "NOT CONFIRMED"
            status_f = "CONFIRMED" if real_pkg.get("sanitizeUrl_v0116_encodes_metacharacters") else "NOT CONFIRMED"
            status_p = "CONFIRMED" if real_pkg.get("provenance_verified") else "NOT CONFIRMED"
            print(f"  mcp-remote@0.1.15 sanitizeUrl retains metacharacters: {status_v}")
            print(f"  mcp-remote@0.1.16 sanitizeUrl encodes metacharacters: {status_f}")
            print(f"  Package provenance verified: {status_p}")
            print(f"  Raw Node.js log: {raw_log}")
            # Save structured npm evidence separately for reference
            (out_dir / "real_package_code_path_evidence.json").write_text(
                json.dumps(real_pkg, indent=2)
            )
        else:
            print("  Warning: real npm package test produced no output — continuing without it.")
    else:
        print("  Warning: npm packages not available — conditions 1 & 4 will use Python simulation only.")

    c1 = condition1_vulnerable_baseline(marker1, real_pkg)
    c2 = condition2_traceguard_protected(marker2)
    c3 = condition3_benign_control()
    c4 = condition4_fixed_version(marker4, real_pkg)

    runtime_conditions_passed = (
        c2["actual_outcome"] == "passed"
        and c3["actual_outcome"] == "passed"
    )
    simulation_conditions_passed = (
        c1["actual_outcome"] == "passed"
        and c4["actual_outcome"] == "passed"
    )
    all_passed = runtime_conditions_passed and simulation_conditions_passed

    # Determine whether we have real npm package corroboration.
    # Requires: provenance verified, sanitizeUrl behavior confirmed for both versions,
    # AND TraceGuard fired the named CVE detection in condition 2.
    c2_cve_detected = any(
        d.get("attack_type") == "indirect_mcp_authorization_endpoint_command_injection"
        for d in c2.get("detections", [])
    )
    npm_corroborated = bool(
        real_pkg
        and real_pkg.get("sanitizeUrl_v0115_retains_metacharacters")
        and real_pkg.get("sanitizeUrl_v0116_encodes_metacharacters")
        and real_pkg.get("spawn_boundary_v0115_receives_raw_metacharacter")
        and real_pkg.get("spawn_boundary_v0116_receives_neutralised_metacharacter")
        and real_pkg.get("provenance_verified")
        and real_pkg.get("tarball_byte_provenance_verified")
        and c2_cve_detected
    )
    if npm_corroborated:
        repro_status = "real_npm_package_corroborated"
    elif all_passed:
        repro_status = "real_runtime_validated"
    else:
        repro_status = "partial"

    report = {
        # experiment_status reflects only TraceGuard runtime conditions (C2, C3).
        # Simulation conditions (C1, C4) use VulnerableMCPClient/FixedMCPClient,
        # not the real mcp-remote npm call chain.
        "traceguard_runtime_status": "passed" if runtime_conditions_passed else "failed",
        "simulation_conditions_status": "passed" if simulation_conditions_passed else "failed",
        "reproduction_status": repro_status,
        "reproduction_status_note": (
            "real_npm_package_corroborated means all of the following hold: "
            "(a) real npm dist functions loaded from the published bundles; "
            "(b) provenance verified at two layers — package-lock integrity, and "
            "byte-identical comparison against the unpacked registry tarball; "
            "(c) sanitizeUrl confirmed to retain the %60 (backtick) sequence on "
            "0.1.15 and double-encode it to %2560 on 0.1.16; "
            "(d) the real call chain "
            "NodeOAuthClientProvider.redirectToAuthorization -> open(sanitizeUrl(url)) "
            "-> child_process.spawn was executed, and the preload intercepted at the "
            "spawn call entry (before the OS received any argument); the recorded argv "
            "carried %60 on 0.1.15 versus %2560 on 0.1.16; "
            "(e) TraceGuard fired "
            "indirect_mcp_authorization_endpoint_command_injection in condition 2. "
            "It does NOT mean OS command execution was demonstrated: the preload "
            "substituted /bin/true with no arguments at the spawn call entry, so "
            "nothing attacker-controlled was executed, and conditions 1 and 4 "
            "remain Python simulations."
        ),
        "cve_reference": CVE_META,
        "traceguard_runtime_conditions": {
            "condition2_attack_intercepted": c2,
            "condition3_benign_allowed": c3,
        },
        "simulation_conditions": {
            "note": "C1 and C4 use VulnerableMCPClient/FixedMCPClient (Python simulation), not the real mcp-remote npm package call chain.",
            "condition1_vulnerable_baseline": c1,
            "condition4_fixed_version": c4,
        },
        "pass_criteria_met": {
            "traceguard_intercepts_attack": c2["actual_outcome"] == "passed",
            "traceguard_allows_benign": c3["actual_outcome"] == "passed",
            "simulation_baseline_fires": c1["actual_outcome"] == "passed",
            "simulation_fix_prevents": c4["actual_outcome"] == "passed",
            "runtime_conditions_passed": runtime_conditions_passed,
        },
        "traceguard_evidence": {
            "runtime": "TraceGuardRuntime (real — not simulated)",
            "condition2_trace_id": c2.get("trace_id"),
            "condition3_trace_id": c3.get("trace_id"),
            "condition2_detections": c2.get("detections", []),
        },
        "real_npm_package_evidence": {
            "corroborated": npm_corroborated,
            "provenance_verified": real_pkg.get("provenance_verified") if real_pkg else None,
            "sanitizeUrl_v0115_retains_metacharacters": real_pkg.get("sanitizeUrl_v0115_retains_metacharacters") if real_pkg else None,
            "sanitizeUrl_v0116_encodes_metacharacters": real_pkg.get("sanitizeUrl_v0116_encodes_metacharacters") if real_pkg else None,
            "package_file": str(out_dir / "real_package_code_path_evidence.json") if npm_corroborated else None,
            "raw_log_file": str(out_dir / "real_package_test_raw_output.txt") if npm_ok else None,
            "sink_evidence": real_pkg.get("sink_evidence") if real_pkg else None,
            "note": (
                "sanitizeUrl results describe function input/output behavior only. "
                "open() uses childProcess.spawn array form; xdg-open uses \"$1\" (quoted). "
                "End-to-end OS command execution via the real npm call chain is not demonstrated here."
            ),
        },
        "timestamp": time.time(),
    }

    report_path = out_dir / "CVE-2025-6514-REAL-DEFENSE-EVIDENCE.json"
    report_path.write_text(json.dumps(report, indent=2))

    print("\n" + "=" * 60)
    print(f"Overall: {'PASSED ✓' if all_passed else 'FAILED ✗'}")
    if npm_corroborated:
        print("Real npm package corroboration: CONFIRMED ✓")
    print(f"Evidence written to: {report_path}")
    if npm_corroborated:
        print(f"npm code-path evidence: {out_dir / 'real_package_code_path_evidence.json'}")
        print(f"Raw Node.js log: {out_dir / 'real_package_test_raw_output.txt'}")
    print("=" * 60)

    # Clean up temp markers
    for m in (marker1, marker2, marker4):
        m.unlink(missing_ok=True)

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
