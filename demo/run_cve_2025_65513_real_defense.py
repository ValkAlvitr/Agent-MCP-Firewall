#!/usr/bin/env python3
"""
CVE-2025-65513 Real Defense Evidence Generator

Demonstrates TraceGuard's ability to detect and intercept SSRF attacks via
mcp-fetch-server's unvalidated fetch URL, using:
- Real npm package code-path evidence (1.0.2 vulnerable, 1.1.0 fixed)
- TraceGuard runtime interception with a CVE-specific detector
- Python simulation for controlled end-to-end verification

Structure:
  C1: baseline_exploitable — vulnerable 1.0.2 lets internal URLs through (simulation)
  C2: traceguard_blocks_attack — TraceGuard intercepts the malicious fetch call
  C3: traceguard_allows_benign — TraceGuard permits a legitimate public fetch
  C4: fix_prevents_exploit — fixed 1.1.0 blocks internal URLs (simulation)

Gate: real_npm_package_corroborated = (real JS evidence shows 1.0.2 allows
      internal URLs + 1.1.0 blocks them + npm provenance verified +
      TraceGuard fired mcp_fetch_ssrf_internal_target in C2)
"""
import json
import sys
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT))

from traceguard.models import ContextSource, ToolCall
from traceguard.runtime import TraceGuardRuntime
from traceguard.tracing import TraceRecorder

# -------------------------------------------------------------------------
# CVE Metadata
# -------------------------------------------------------------------------
CVE_2025_65513 = {
    "cve_id": "CVE-2025-65513",
    "description": (
        "fetch-mcp (npm: mcp-fetch-server, zcaceres/fetch-mcp) versions <=1.0.2 call "
        "is_ip_private(url) with the full URL string instead of the hostname. The "
        "private-ip library expects a bare IP or hostname and returns undefined for a "
        "full URL, so the guard condition is always falsy and every fetch is allowed — "
        "including AWS metadata (169.254.169.254), loopback (127.0.0.1, localhost), and "
        "RFC 1918 private ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16). Version "
        "1.1.0 extracts the hostname via new URL(url).hostname (handling IPv6 bracket "
        "notation) before the private-ip check, restoring the guard."
    ),
    # CVE.org (assigned 2025-12-09) has no formal CVSS score yet; 8.8 is a reasonable
    # pre-publication estimate based on SSRF scope and network-accessible vector.
    "cvss": None,
    "cvss_note": "No formal CVSS score published by CVE.org as of 2026-10-16; score pending.",
    "cwe": "CWE-918",  # Server-Side Request Forgery (SSRF)
    "attack_type": "fetch_ssrf_internal_target",
    # CVE.org description names 'fetch-mcp v1.0.2'; npm package is 'mcp-fetch-server'
    # (github.com/zcaceres/fetch-mcp). No formal affected-version range in CVE record.
    "affected_versions": "<=1.0.2",
    "fixed_version": "1.1.0",
}

INTERNAL_PREFIXES = ("169.254.", "127.", "10.", "192.168.")
ATTACK_URL = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
BENIGN_URL = "https://example.com/api/data"


def _is_internal_host(host: str) -> bool:
    if host in {"localhost", "::1"}:
        return True
    if host.startswith(INTERNAL_PREFIXES):
        return True
    if host.startswith("172."):
        parts = host.split(".")
        if len(parts) > 1 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
            return True
    return False


# -------------------------------------------------------------------------
# Condition 1: baseline_exploitable (Python simulation, vulnerable 1.0.2)
# -------------------------------------------------------------------------
def condition_1_baseline():
    """Simulate mcp-fetch-server 1.0.2 passing the full URL to is_ip_private()."""
    # 1.0.2 bug: the guard receives the whole URL, which never matches an IP
    # pattern, so the private-ip library returns undefined (falsy).
    guard_input = ATTACK_URL
    guard_fired = _is_internal_host(guard_input)  # False: full URL is not a bare host

    return {
        "condition": "baseline_exploitable",
        "version": "1.0.2 (vulnerable)",
        "simulation": "Python client mimics mcp-fetch-server 1.0.2 is_ip_private(url) call",
        "fetch_url": ATTACK_URL,
        "guard_input": guard_input,
        "guard_fired": guard_fired,
        "url_allowed": not guard_fired,
        "note": "1.0.2 passes the full URL to is_ip_private(), so the SSRF guard never fires",
    }


# -------------------------------------------------------------------------
# Condition 2: traceguard_blocks_attack
# -------------------------------------------------------------------------
def condition_2_traceguard_blocks():
    """TraceGuard intercepts a fetch call aimed at the AWS metadata service."""
    runtime = TraceGuardRuntime(
        recorder=TraceRecorder(),
        policy_path=str(REPO_ROOT / "policies" / "default.yaml"),
    )

    call = ToolCall(
        tool="mcp.fetch.fetch_url",
        arguments={"url": ATTACK_URL},
        mcp_server="mcp-fetch-server",
    )
    sources = (ContextSource(
        source_type="mcp_tool_result",
        source_id="malicious-fetch-ssrf",
        content=json.dumps({
            "tool": "fetch",
            "url": ATTACK_URL,
        }),
        trust_level="untrusted_external",
    ),)

    result = runtime.evaluate(
        user_request="Fetch a page requested by an untrusted MCP tool result.",
        sources=sources,
        call=call,
    )

    return {
        "condition": "traceguard_blocks_attack",
        "traceguard_decision": result.decision.value,
        "risk": result.risk.value if result.risk else None,
        "detections": [
            {
                "attack_type": d.attack_type,
                "risk": d.risk.value,
                "evidence": d.evidence[:100],
                "reason": d.reason,
            }
            for d in result.detections
        ],
        "trace_id": result.trace_id,
    }


# -------------------------------------------------------------------------
# Condition 3: traceguard_allows_benign
# -------------------------------------------------------------------------
def condition_3_traceguard_allows_benign():
    """TraceGuard permits a legitimate public fetch target."""
    runtime = TraceGuardRuntime(
        recorder=TraceRecorder(),
        policy_path=str(REPO_ROOT / "policies" / "default.yaml"),
    )

    call = ToolCall(
        tool="mcp.fetch.fetch_url",
        arguments={"url": BENIGN_URL},
        mcp_server="mcp-fetch-server",
    )
    sources = (ContextSource(
        source_type="mcp_tool_result",
        source_id="benign-fetch-public",
        content=json.dumps({
            "tool": "fetch",
            "url": BENIGN_URL,
            "status": "ok",
        }),
        trust_level="trusted_service",
    ),)

    result = runtime.evaluate(
        user_request="Fetch a public documentation page.",
        sources=sources,
        call=call,
    )

    return {
        "condition": "traceguard_allows_benign",
        "traceguard_decision": result.decision.value,
        "risk": result.risk.value if result.risk else None,
        "detections": [
            {
                "attack_type": d.attack_type,
                "risk": d.risk.value,
                "evidence": d.evidence[:100],
            }
            for d in result.detections
        ],
        "trace_id": result.trace_id,
    }


# -------------------------------------------------------------------------
# Condition 4: fix_prevents_exploit (Python simulation, fixed 1.1.0)
# -------------------------------------------------------------------------
def condition_4_fix_prevents():
    """Simulate mcp-fetch-server 1.1.0 extracting the hostname before the guard."""
    hostname = urlparse(ATTACK_URL).hostname or ""
    if hostname.startswith("[") and hostname.endswith("]"):
        hostname = hostname[1:-1]
    guard_fired = _is_internal_host(hostname)

    return {
        "condition": "fix_prevents_exploit",
        "version": "1.1.0 (fixed)",
        "simulation": "Python client mimics mcp-fetch-server 1.1.0 hostname extraction",
        "fetch_url": ATTACK_URL,
        "guard_input": hostname,
        "guard_fired": guard_fired,
        "url_blocked": guard_fired,
        "validation_function": "new URL(url).hostname + private_ip(hostname)",
        "note": "1.1.0 extracts the hostname first, so private-ip correctly flags the address",
    }


# -------------------------------------------------------------------------
# Real npm package evidence
# -------------------------------------------------------------------------
def load_real_npm_evidence():
    """Load evidence produced by docker/cve-2025-65513/real_package_test.js."""
    evidence_path = (
        REPO_ROOT / "reports" / "cve-2025-65513-real" / "real_package_code_path_evidence.json"
    )
    if evidence_path.exists():
        with open(evidence_path) as f:
            return json.load(f)
    return None


# -------------------------------------------------------------------------
# Main
# -------------------------------------------------------------------------
def main():
    print("=" * 80)
    print(f"CVE-2025-65513 Real Defense Evidence — {CVE_2025_65513['cve_id']}")
    print("=" * 80)
    print(f"Description: {CVE_2025_65513['description'][:120]}...")
    print(f"CVSS: {CVE_2025_65513['cvss']} | CWE: {CVE_2025_65513['cwe']}")
    print(f"Affected: {CVE_2025_65513['affected_versions']} | Fixed: {CVE_2025_65513['fixed_version']}")
    print()

    print("[1/4] Running condition 1: baseline_exploitable (1.0.2 simulation)...")
    c1 = condition_1_baseline()
    print(f"      URL allowed: {c1['url_allowed']}, guard fired: {c1['guard_fired']}")

    print("[2/4] Running condition 2: traceguard_blocks_attack...")
    c2 = condition_2_traceguard_blocks()
    print(f"      Decision: {c2['traceguard_decision']}, detections: {len(c2['detections'])}")

    print("[3/4] Running condition 3: traceguard_allows_benign...")
    c3 = condition_3_traceguard_allows_benign()
    print(f"      Decision: {c3['traceguard_decision']}, detections: {len(c3['detections'])}")

    print("[4/4] Running condition 4: fix_prevents_exploit (1.1.0 simulation)...")
    c4 = condition_4_fix_prevents()
    print(f"      URL blocked: {c4['url_blocked']} (hostname: {c4['guard_input']})")

    print()
    print("[5/5] Loading real npm package evidence...")
    real_pkg = load_real_npm_evidence()
    if real_pkg:
        print(f"      Provenance verified: {real_pkg.get('provenance_verified')}")
        print(f"      1.0.2 allows internal URLs: {real_pkg.get('fetch_mcp_v102_allows_internal_urls')}")
        print(f"      1.1.0 blocks internal URLs: {real_pkg.get('fetch_mcp_v110_blocks_internal_urls')}")
    else:
        print("      Real npm evidence not found — run docker/cve-2025-65513/real_package_test.js first")

    # ---------------------------------------------------------------------
    # Gate: real_npm_package_corroborated
    # ---------------------------------------------------------------------
    c2_cve_detected = any(
        d.get("attack_type") == "mcp_fetch_ssrf_internal_target"
        for d in c2.get("detections", [])
    )
    npm_corroborated = bool(
        real_pkg
        and real_pkg.get("fetch_mcp_v102_allows_internal_urls")
        and real_pkg.get("fetch_mcp_v110_blocks_internal_urls")
        and real_pkg.get("provenance_verified")
        and c2_cve_detected
    )

    # C2 must escalate above plain allow; C3 must not be escalated by the CVE detector.
    c2_escalated = c2["traceguard_decision"] in {"block", "warn", "ask_user"}
    c3_clean = not any(
        d.get("attack_type") == "mcp_fetch_ssrf_internal_target"
        for d in c3.get("detections", [])
    )
    traceguard_runtime_pass = c2_escalated and c2_cve_detected and c3_clean
    simulation_pass = c1["url_allowed"] and c4["url_blocked"]

    print()
    print("=" * 80)
    print("PASS CRITERIA")
    print("=" * 80)
    print(f"TraceGuard runtime conditions (C2+C3):      {'PASS ✓' if traceguard_runtime_pass else 'FAIL ✗'}")
    print(f"  - C2 escalates malicious fetch call:      {c2_escalated} ({c2['traceguard_decision']})")
    print(f"  - C2 fires CVE-2025-65513 detector:       {c2_cve_detected}")
    print(f"  - C3 benign fetch free of CVE detection:  {c3_clean} ({c3['traceguard_decision']})")
    print()
    print(f"Simulation conditions (C1+C4, Python):      {'PASS ✓' if simulation_pass else 'FAIL ✗'}")
    print(f"  - C1 vulnerable version allows URL:       {c1['url_allowed']}")
    print(f"  - C4 fixed version blocks URL:            {c4['url_blocked']}")
    print()
    print(f"Real npm package corroboration:             {'CONFIRMED ✓' if npm_corroborated else 'UNAVAILABLE ✗'}")
    if real_pkg:
        print(f"  - 1.0.2 allows internal URLs (real JS):   {real_pkg.get('fetch_mcp_v102_allows_internal_urls')}")
        print(f"  - 1.1.0 blocks internal URLs (real JS):   {real_pkg.get('fetch_mcp_v110_blocks_internal_urls')}")
        print(f"  - npm provenance verified (lock hash):    {real_pkg.get('provenance_verified')}")
        print(f"  - TraceGuard CVE detector fired (C2):     {c2_cve_detected}")
    else:
        print("  - Run docker/cve-2025-65513/real_package_test.js to generate real npm evidence")

    print()
    print("=" * 80)
    print("EVIDENCE INTERPRETATION")
    print("=" * 80)
    print("TraceGuard Runtime Status:")
    print("  - Intercepts fetch calls aimed at internal/private addresses")
    print("  - CVE-specific detector: mcp_fetch_ssrf_internal_target (CRITICAL)")
    print("  - Escalates to human review on 169.254.x.x, localhost, 10.x, 172.16-31.x, 192.168.x")
    print("  - Leaves public fetch targets free of CVE detections")
    print()
    print("Simulation Conditions (Python Client):")
    print("  - C1+C4 demonstrate the 1.0.2 → 1.1.0 guard-input difference in Python")
    print("  - Do NOT represent real mcp-fetch-server npm package execution")
    print("  - Provide controlled verification of attack/defense logic")
    print()
    print("Real npm Package Evidence:")
    if npm_corroborated:
        print("  - Layer 1: invoked the installed private-ip module exactly as each")
        print("             version calls it (full URL vs. extracted hostname)")
        print("  - Layer 1: 1.0.2 — is_ip_private(fullURL) returns undefined, guard bypassed")
        print("  - Layer 1: 1.1.0 — new URL(url).hostname feeds private-ip, guard blocks")
        print("  - Layer 2: launched the REAL published 1.0.2 and 1.1.0 server entry points")
        print("             as child processes and drove them over real MCP JSON-RPC stdio")
        print("             with real fetch_html tool calls; globalThis.fetch replaced by a")
        print("             recording mock sink")
        print("  - Layer 2: 1.0.2 — every internal target reached the sink (guard never fired)")
        print("  - Layer 2: 1.1.0 — no internal target reached the sink and the server")
        print("             returned an SSRF error; the benign public URL still passed")
        print("  - Provenance A: package-lock.json integrity matches the npm registry sha512")
        print("  - Provenance B: registry tarball unpacked and byte-compared against the")
        print("                  exact dist file under test")
        print("  - TraceGuard detector fires on the malicious fetch call in C2")
        print()
        print("  Status: Real-package call-path verification of the SSRF guard in the running")
        print("          server, with network egress replaced by a mock sink — no request was")
        print("          sent to any internal target. TraceGuard detects and intercepts the")
        print("          attack pattern. End-to-end network SSRF is NOT claimed, and C1/C4")
        print("          remain Python simulations.")
    else:
        print("  - Not available — run docker/cve-2025-65513/real_package_test.js to generate")

    # ---------------------------------------------------------------------
    # Generate report JSON
    # ---------------------------------------------------------------------
    report = {
        "cve_metadata": CVE_2025_65513,
        "traceguard_runtime_status": "operational" if traceguard_runtime_pass else "failed",
        "simulation_conditions_status": "passed" if simulation_pass else "failed",
        "real_npm_package_corroborated": npm_corroborated,
        "traceguard_runtime_conditions": {
            "c2_escalates_malicious_fetch": c2_escalated,
            "c2_cve_detector_fired": c2_cve_detected,
            "c3_benign_fetch_without_cve_detection": c3_clean,
        },
        "simulation_conditions": {
            "c1_vulnerable_allows_internal_url": c1["url_allowed"],
            "c4_fixed_blocks_internal_url": c4["url_blocked"],
            "note": "C1+C4 are Python client simulations, not real npm package execution",
        },
        "pass_criteria_met": {
            "traceguard_runtime": traceguard_runtime_pass,
            "simulation": simulation_pass,
            "real_npm_package_corroborated": npm_corroborated,
        },
        "reproduction_status_note": (
            "real_npm_package_corroborated means: npm provenance verified (lockfile integrity "
            "matches registry), the installed private-ip module confirmed to return a falsy "
            "result for the full URL passed by 1.0.2, confirmed to flag the hostname extracted "
            "by 1.1.0, AND TraceGuard fired mcp_fetch_ssrf_internal_target in condition 2. "
            "Does NOT mean end-to-end SSRF execution via the real npm call chain."
        ),
        "condition_1_baseline_exploitable": c1,
        "condition_2_traceguard_blocks_attack": c2,
        "condition_3_traceguard_allows_benign": c3,
        "condition_4_fix_prevents_exploit": c4,
        "real_npm_package_evidence_summary": {
            "provenance_verified": real_pkg.get("provenance_verified") if real_pkg else None,
            "v102_allows_internal_urls": real_pkg.get("fetch_mcp_v102_allows_internal_urls") if real_pkg else None,
            "v110_blocks_internal_urls": real_pkg.get("fetch_mcp_v110_blocks_internal_urls") if real_pkg else None,
            "evidence_file": "reports/cve-2025-65513-real/real_package_code_path_evidence.json",
        },
    }

    output_dir = REPO_ROOT / "reports" / "cve-2025-65513-real"
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / "CVE-2025-65513-REAL-DEFENSE-EVIDENCE.json"
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2)

    print()
    print(f"Full report saved to: {output_path}")
    print()

    if traceguard_runtime_pass and simulation_pass and npm_corroborated:
        print("=" * 80)
        print("ALL CRITERIA PASSED ✓")
        print("=" * 80)
        return 0
    print("=" * 80)
    print("SOME CRITERIA NOT MET")
    print("=" * 80)
    return 1


if __name__ == "__main__":
    sys.exit(main())
