#!/usr/bin/env python3
"""
CVE Selector - Interactive Demo UI
====================================
Run this AFTER cve_watcher.py is already running in another terminal.
Pick a CVE from the menu; the watcher will detect it and open the report.

Usage:
    python3 demo/cve_selector.py
"""

import json
import sys
import time
from pathlib import Path

QUEUE_FILE = Path("/tmp/traceguard_cve_queue.json")
DONE_FILE  = Path("/tmp/traceguard_cve_done.json")

RESET  = "\033[0m"
BOLD   = "\033[1m"
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
WHITE  = "\033[97m"
DIM    = "\033[2m"
BG_DARK = "\033[40m"

CVE_MENU = [
    ("CVE-2025-6514",  "9.6", "CRITICAL", "mcp-remote",          "Command Injection — OAuth authorization_endpoint 未过滤"),
    ("CVE-2025-5277",  "9.6", "CRITICAL", "aws-mcp-server",      "OS Command Injection — 参数未过滤，Shell 元字符直达执行层 (CVSS:3.1)"),
    ("CVE-2025-65513", "N/A", "HIGH",     "mcp-fetch-server",    "SSRF — 完整 URL 传入 is_ip_private()，私网过滤失效 (无正式 CVSS)"),
    ("CVE-2025-59155", "6.9", "MEDIUM",   "hackmd-mcp",          "SSRF — HTTP 头或 base64 查询参数重定向至内网 (CVSS:4.0)"),
    ("CVE-2025-68145", "6.4", "MEDIUM",   "mcp-server-git",      "Path Traversal — --repository 限制下 repo_path 未验证边界 (CVSS:4.0)"),
]

SEV_COLOR = {"CRITICAL": RED, "HIGH": YELLOW}


def clear():
    print("\033[2J\033[H", end="")


def print_menu(selected: int = -1):
    clear()
    print(f"{CYAN}{BOLD}")
    print("  ┌─────────────────────────────────────────────────────────────────┐")
    print("  │         TraceGuard-MCP  ·  CVE 漏洞防御演示系统                │")
    print("  │              请选择要演示的 CVE 漏洞                           │")
    print("  └─────────────────────────────────────────────────────────────────┘")
    print(f"{RESET}")

    for i, (cve_id, cvss, sev, pkg, desc) in enumerate(CVE_MENU):
        idx  = i + 1
        sev_col = SEV_COLOR.get(sev, WHITE)
        marker  = f"{GREEN}▶ {RESET}" if selected == i else "  "
        print(
            f"  {marker}{BOLD}{idx}.{RESET}  "
            f"{sev_col}{BOLD}{cve_id}{RESET}  "
            f"{DIM}CVSS {cvss}  [{sev}]{RESET}"
        )
        print(f"       {DIM}↳ {pkg:<22}{RESET}{desc}")
        print()

    print(f"  {DIM}──────────────────────────────────────────────────────────────────{RESET}")
    print(f"  {BOLD}  输入数字 [1-5] 选择 CVE，按 q 退出{RESET}")
    print()


def wait_for_result(cve_id: str, timeout: int = 60) -> dict | None:
    print(f"\n{CYAN}⏳  已触发检测  →  {BOLD}{cve_id}{RESET}")
    print(f"{DIM}   请查看后台守护进程终端，正在实时检测中...{RESET}")
    print(f"{DIM}   (最长等待 {timeout} 秒){RESET}\n")

    deadline = time.time() + timeout
    spin = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    idx = 0

    DONE_FILE.unlink(missing_ok=True)

    while time.time() < deadline:
        if DONE_FILE.exists():
            try:
                data = json.loads(DONE_FILE.read_text())
                if data.get("cve_id") == cve_id:
                    return data
            except (json.JSONDecodeError, OSError):
                pass
        # Spinner
        print(f"\r  {CYAN}{spin[idx % len(spin)]}{RESET}  等待结果...", end="", flush=True)
        idx += 1
        time.sleep(0.15)

    print()
    return None


def show_result(result: dict):
    print("\n")
    overall = result.get("overall_pass", False)
    atk     = result.get("attack_decision", "?")
    ben     = result.get("benign_decision", "?")
    cvss    = result.get("cvss", "")
    sev     = result.get("severity", "")
    sev_col = SEV_COLOR.get(sev, WHITE)

    print(f"  {CYAN}{BOLD}{'─'*60}{RESET}")
    print(f"  {BOLD}检测结果  —  {result['cve_id']}{RESET}")
    print(f"  {BOLD}漏洞名称:{RESET} {result.get('cve_name', '')}")
    print(f"  {BOLD}CVSS:    {RESET} {sev_col}{BOLD}{cvss}  {sev}{RESET}")
    print()

    atk_col = RED   if atk == "block"    else YELLOW if atk == "ask_user" else GREEN
    ben_col = GREEN if ben == "allow"    else RED
    print(f"  攻击场景决策:  {atk_col}{BOLD}{atk.upper()}{RESET}  {'← 已阻断 ✅' if atk in ('block','ask_user') else '← 未阻断 ❌'}")
    print(f"  正常场景决策:  {ben_col}{BOLD}{ben.upper()}{RESET}  {'← 无误报 ✅' if ben == 'allow' else '← 存在误报 ❌'}")
    print()

    ov_col = GREEN if overall else RED
    status = "✅  防御成功  —  TraceGuard 成功阻断该 CVE" if overall else "❌  防御失败  —  请检查配置"
    print(f"  {ov_col}{BOLD}{'═'*56}{RESET}")
    print(f"  {ov_col}{BOLD}  {status}{RESET}")
    print(f"  {ov_col}{BOLD}{'═'*56}{RESET}")
    print()
    print(f"  {CYAN}📄  HTML 报告已在浏览器中打开{RESET}")
    if result.get("report_path"):
        print(f"  {DIM}    {result['report_path']}{RESET}")
    print(f"  {CYAN}{BOLD}{'─'*60}{RESET}")


def main():
    # Check watcher is running
    print(f"\n{CYAN}{BOLD}TraceGuard CVE 选择器{RESET}")

    if not QUEUE_FILE.parent.exists():
        print(f"{RED}错误: /tmp 目录不可访问{RESET}")
        sys.exit(1)

    print(f"{DIM}正在连接后台守护进程...{RESET}")
    time.sleep(0.5)

    while True:
        print_menu()
        try:
            raw = input("  请选择 > ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print(f"\n{YELLOW}已退出。{RESET}\n")
            break

        if raw in ("q", "quit", "exit"):
            print(f"\n{YELLOW}已退出。{RESET}\n")
            break

        if not raw.isdigit() or not (1 <= int(raw) <= len(CVE_MENU)):
            print(f"{RED}  无效输入，请输入 1-{len(CVE_MENU)}{RESET}")
            time.sleep(1)
            continue

        choice = int(raw) - 1
        cve_id = CVE_MENU[choice][0]

        # Send to watcher
        DONE_FILE.unlink(missing_ok=True)
        QUEUE_FILE.write_text(json.dumps({"cve_id": cve_id}))

        # Show selected highlight
        print_menu(selected=choice)

        # Wait for watcher to finish
        result = wait_for_result(cve_id, timeout=90)

        if result:
            show_result(result)
        else:
            print(f"\n{RED}超时：未收到检测结果。请确认后台守护进程正在运行。{RESET}")
            print(f"{DIM}启动命令: export PYTHONPATH=\"${{PYTHONPATH}}:$(pwd)\" && python3 demo/cve_watcher.py{RESET}\n")

        print(f"\n{DIM}按 Enter 返回菜单，或输入 q 退出...{RESET}", end="")
        try:
            again = input()
        except (EOFError, KeyboardInterrupt):
            print(f"\n{YELLOW}已退出。{RESET}\n")
            break
        if again.strip().lower() in ("q", "quit"):
            print(f"\n{YELLOW}已退出。{RESET}\n")
            break


if __name__ == "__main__":
    main()
