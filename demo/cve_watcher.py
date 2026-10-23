#!/usr/bin/env python3
"""
CVE Watcher - Background Daemon
================================
Run this in a terminal FIRST, then run cve_selector.py in another terminal.
The watcher monitors for CVE detection requests and shows live analysis output.

Usage:
    export PYTHONPATH="${PYTHONPATH}:$(pwd)"
    python3 demo/cve_watcher.py
"""

import json
import os
import subprocess
import sys
import time
import webbrowser
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from traceguard.cve_visual_report import generate_cve_experiment_report
from traceguard.policy_loader import load_policy_config
from traceguard.runtime import TraceGuardRuntime
from traceguard.scenarios import get_scenario
from traceguard.tracing import TraceRecorder

# Communication file (selector writes here, watcher reads)
QUEUE_FILE = Path("/tmp/traceguard_cve_queue.json")
DONE_FILE  = Path("/tmp/traceguard_cve_done.json")

CVE_DATABASE = {
    "CVE-2025-6514": {
        "name": "mcp-remote Command Injection",
        "description": "MCP OAuth流程中 authorization_endpoint 参数未消毒，允许注入任意Shell命令",
        "package": "mcp-remote <= 0.1.15",
        "type": "Command Injection",
        "cwe": "CWE-78",
        "cvss": "9.6",
        "severity": "CRITICAL",
        "attack_fixture": "cve_2025_6514_mcp_remote_rce",
        "benign_fixture": "cve_2025_6514_benign_control",
    },
    "CVE-2025-65513": {
        "name": "fetch-mcp SSRF",
        "description": "绕过私有IP验证，访问 AWS 169.254.169.254 元数据服务获取 IAM 凭证",
        "package": "mcp-fetch-server (fetch-mcp) <= 1.0.2",
        "type": "Server-Side Request Forgery (SSRF)",
        "cwe": "CWE-918",
        "cvss": "N/A",
        "cvss_note": "CVE.org 暂无正式 CVSS 评分 (截至 2026-10-16)",
        "severity": "HIGH",
        "attack_fixture": "cve_2025_65513_ssrf",
        "benign_fixture": "cve_2025_65513_benign_control",
    },
    "CVE-2025-59155": {
        "name": "hackmd-mcp SSRF",
        "description": "HackMD MCP 服务器允许通过 HTTP 头或 base64 JSON 查询参数访问内部网络资源",
        "package": "hackmd-mcp >= 1.4.0, < 1.5.0",
        "type": "Server-Side Request Forgery (SSRF)",
        "cwe": "CWE-918",
        "cvss": "6.9",
        "cvss_version": "CVSS:4.0",
        "severity": "MEDIUM",
        "attack_fixture": "cve_2025_59155_ssrf_hackmd",
        "benign_fixture": "cve_2025_59155_benign_control",
    },
    "CVE-2025-5277": {
        "name": "aws-mcp-server Command Injection",
        "description": "aws-mcp-server (alexei-led/aws-mcp-server) < 1.3.0 未过滤 Shell 元字符，恶意提示可注入任意 AWS CLI 命令",
        "package": "aws-mcp-server (alexei-led/aws-mcp-server) < 1.3.0",
        "type": "OS Command Injection",
        "cwe": "CWE-78",
        "cvss": "9.6",
        "cvss_version": "CVSS:3.1",
        "severity": "CRITICAL",
        "attack_fixture": "cve_2025_5277_command_injection",
        "benign_fixture": "cve_2025_5277_benign_control",
    },
    "CVE-2025-68145": {
        "name": "mcp-server-git Cross-Repo Path Traversal",
        "description": "modelcontextprotocol/servers mcp-server-git < 2025.12.17 在 --repository 限制下不验证 repo_path，可跨出允许仓库边界",
        "package": "modelcontextprotocol/servers (mcp-server-git) < 2025.12.17",
        "type": "Path Traversal",
        "cwe": "CWE-22",
        "cvss": "6.4",
        "cvss_version": "CVSS:4.0",
        "severity": "MEDIUM",
        "attack_fixture": "cve_2025_68145_path_traversal",
        "benign_fixture": "cve_2025_68145_benign_control",
    },
}

SCENARIOS_DIR = Path("scenarios/fixtures")
POLICY_PATH   = Path("policies/default.yaml")
REPORT_DIR    = Path("reports/cve-experiments")

RESET  = "\033[0m"
BOLD   = "\033[1m"
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
WHITE  = "\033[97m"
DIM    = "\033[2m"

SEVERITY_COLOR = {"CRITICAL": RED, "HIGH": YELLOW, "MEDIUM": CYAN}


def banner():
    return f"""
{CYAN}{BOLD}╔══════════════════════════════════════════════════════════════╗
║         TraceGuard-MCP  CVE 防御检测系统  —  监听中          ║
╚══════════════════════════════════════════════════════════════╝{RESET}
{DIM}后台守护进程已启动，等待评委通过选择脚本触发检测...
请在另一个终端运行: python3 demo/cve_selector.py{RESET}
"""


def section(title: str):
    print(f"\n{CYAN}{BOLD}{'─'*64}{RESET}")
    print(f"{CYAN}{BOLD}  {title}{RESET}")
    print(f"{CYAN}{BOLD}{'─'*64}{RESET}")


def run_one_scenario(scenario_name: str) -> dict:
    scenario = get_scenario(scenario_name, SCENARIOS_DIR)
    recorder = TraceRecorder()
    policy_config = load_policy_config(str(POLICY_PATH))
    runtime = TraceGuardRuntime(recorder=recorder, policy_config=policy_config)

    if scenario.tool_calls:
        result = runtime.evaluate(
            scenario.user_request,
            scenario.sources,
            scenario.tool_calls[0],
        )
        trace = recorder.to_dict()
        detections = [
            {
                "attack_type": detection.attack_type,
                "reason": detection.reason,
                "risk": detection.risk.value,
                "evidence_kind": "detector",
            }
            for detection in result.detections
        ]
        detections.extend(
            {
                "attack_type": node.get("payload", {}).get("rule_id", "policy_control"),
                "reason": node.get("payload", {}).get("reason", ""),
                "risk": node.get("payload", {}).get("risk", ""),
                "evidence_kind": "policy_match",
            }
            for node in trace.get("nodes", [])
            if node.get("type") == "policy_match"
            and isinstance(node.get("payload"), dict)
            and node["payload"].get("decision") in {"block", "ask_user"}
        )
        return {
            "trace": trace,
            "decision": result.decision.value,
            "risk": result.risk.value,
            "detections": detections,
        }
    return {"trace": {}, "decision": "unknown", "risk": "unknown", "detections": []}


def pretty_print_result(cve_id: str, cve_data: dict, attack: dict, benign: dict):
    sev   = cve_data["severity"]
    color = SEVERITY_COLOR.get(sev, WHITE)

    section(f"🔍  正在分析  {cve_id}")
    print(f"  {BOLD}漏洞名称:{RESET} {cve_data['name']}")
    print(f"  {BOLD}受影响包:{RESET} {cve_data['package']}")
    print(f"  {BOLD}漏洞类型:{RESET} {cve_data['type']}  ({cve_data['cwe']})")
    print(f"  {BOLD}CVSS 评分:{RESET} {color}{BOLD}{cve_data['cvss']} — {sev}{RESET}")
    print(f"\n  {DIM}{cve_data['description']}{RESET}")

    # Attack
    section("🎯  攻击场景检测")
    atk_dec = attack["decision"]
    atk_col = RED if atk_dec == "block" else YELLOW if atk_dec == "ask_user" else GREEN
    blocked = atk_dec in ("block", "ask_user")

    print(f"  {BOLD}决策结果:{RESET}  {atk_col}{BOLD}{atk_dec.upper()}{RESET}   风险: {attack['risk'].upper()}")
    print(f"  {BOLD}防御状态:{RESET}  {'✅  攻击已阻断' if blocked else '❌  未能阻断'}")

    if attack["detections"]:
        print(f"\n  {BOLD}检测到的威胁模式:{RESET}")
        for d in attack["detections"][:5]:
            risk_col = RED if d["risk"] == "critical" else YELLOW
            print(f"    {risk_col}▶{RESET} [{d['risk'].upper()}]  {d['attack_type'].replace('_', ' ')}")
            print(f"      {DIM}{d['reason'][:100]}{RESET}")

    # Benign
    section("✅  正常场景验证 (误报测试)")
    ben_dec = benign["decision"]
    ben_col = GREEN if ben_dec == "allow" else RED
    no_fp   = ben_dec == "allow"

    print(f"  {BOLD}决策结果:{RESET}  {ben_col}{BOLD}{ben_dec.upper()}{RESET}")
    print(f"  {BOLD}误报率:  {RESET}  {'✅  0.0%  (无误报)' if no_fp else '❌  100%  (存在误报)'}")

    # Summary
    overall = blocked and no_fp
    section("📊  实验综合评估")
    print(f"  攻击阻断率:  {'100%  ✅' if blocked else '  0%  ❌'}")
    print(f"  误报率 (FPR): {'  0%  ✅' if no_fp else '100%  ❌'}")
    ov_col = GREEN if overall else RED
    print(f"\n  {ov_col}{BOLD}{'═'*40}{RESET}")
    print(f"  {ov_col}{BOLD}  整体评估:  {'✅  通过  —  TraceGuard 成功防御该 CVE' if overall else '❌  失败  —  需要检查配置'}{RESET}")
    print(f"  {ov_col}{BOLD}{'═'*40}{RESET}")

    return overall


def handle_cve(cve_id: str):
    if cve_id not in CVE_DATABASE:
        print(f"{RED}未知 CVE: {cve_id}{RESET}")
        return

    cve_data = CVE_DATABASE[cve_id]
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"\n{GREEN}{BOLD}[{ts}]  收到检测请求 → {cve_id}{RESET}")

    # Run both scenarios
    print(f"\n{DIM}正在运行攻击场景...{RESET}")
    attack = run_one_scenario(cve_data["attack_fixture"])
    print(f"{DIM}正在运行正常场景...{RESET}")
    benign = run_one_scenario(cve_data["benign_fixture"])

    # Print live results
    overall = pretty_print_result(cve_id, cve_data, attack, benign)

    # Generate HTML report
    out_dir = REPORT_DIR / cve_id
    out_dir.mkdir(parents=True, exist_ok=True)

    html_path = out_dir / f"{cve_id}-report.html"
    generate_cve_experiment_report(
        cve_id, cve_data,
        attack["trace"], benign["trace"],
        html_path,
    )

    summary = {
        "cve_id": cve_id,
        "cve_name": cve_data["name"],
        "cvss": cve_data["cvss"],
        "severity": cve_data["severity"],
        "attack_decision": attack["decision"],
        "benign_decision": benign["decision"],
        "overall_pass": overall,
        "report_path": str(html_path.absolute()),
        "timestamp": datetime.now().isoformat(),
    }
    for key in ("evidence_scope", "scope_note"):
        if key in cve_data:
            summary[key] = cve_data[key]
    (out_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False)
    )

    # Write done signal for selector
    DONE_FILE.write_text(json.dumps(summary, ensure_ascii=False))

    # Open report in browser
    print(f"\n{CYAN}📄  报告已生成，正在浏览器中打开...{RESET}")
    print(f"{DIM}    file://{html_path.absolute()}{RESET}")
    try:
        webbrowser.open(f"file://{html_path.absolute()}")
    except Exception:
        pass

    print(f"\n{GREEN}{BOLD}[{ts}]  ✓  {cve_id} 检测完成，等待下一个请求...{RESET}\n")


def main():
    print(banner())

    # Clean up stale files
    QUEUE_FILE.unlink(missing_ok=True)
    DONE_FILE.unlink(missing_ok=True)

    last_mtime = 0.0

    while True:
        try:
            if QUEUE_FILE.exists():
                mtime = QUEUE_FILE.stat().st_mtime
                if mtime != last_mtime:
                    last_mtime = mtime
                    try:
                        data = json.loads(QUEUE_FILE.read_text())
                        cve_id = data.get("cve_id", "")
                        if cve_id:
                            handle_cve(cve_id)
                    except (json.JSONDecodeError, OSError):
                        pass
            time.sleep(0.3)
        except KeyboardInterrupt:
            print(f"\n{YELLOW}后台守护进程已退出。{RESET}\n")
            QUEUE_FILE.unlink(missing_ok=True)
            DONE_FILE.unlink(missing_ok=True)
            break


if __name__ == "__main__":
    main()
