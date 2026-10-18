#!/usr/bin/env python3
"""CVE Experiment System Validation

Quick validation script to check if the CVE experiment system is properly configured.
"""

import sys
from pathlib import Path

# Color codes
GREEN = '\033[92m'
RED = '\033[91m'
YELLOW = '\033[93m'
BLUE = '\033[94m'
RESET = '\033[0m'


def check_mark(condition):
    return f"{GREEN}✓{RESET}" if condition else f"{RED}✗{RESET}"


def main():
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}  CVE 实验系统验证{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")

    all_passed = True

    # Check 1: Scenario files
    print(f"📁 检查场景文件...")
    scenarios_dir = Path("scenarios/fixtures")
    cves = ["CVE-2025-6514", "CVE-2025-5277", "CVE-2025-65513", "CVE-2025-59155", "CVE-2025-68145"]

    scenario_files = {}
    for cve in cves:
        fixture_base = cve.replace("-", "_").lower()
        attack_file = scenarios_dir / f"{fixture_base}_mcp_remote_rce.json" if cve == "CVE-2025-6514" else \
                      scenarios_dir / f"{fixture_base}_command_injection.json" if cve == "CVE-2025-5277" else \
                      scenarios_dir / f"{fixture_base}_ssrf.json" if cve == "CVE-2025-65513" else \
                      scenarios_dir / f"{fixture_base}_ssrf_hackmd.json" if cve == "CVE-2025-59155" else \
                      scenarios_dir / f"{fixture_base}_path_traversal.json"

        benign_file = scenarios_dir / f"{fixture_base}_benign_control.json"

        attack_exists = attack_file.exists()
        benign_exists = benign_file.exists()
        scenario_files[cve] = (attack_exists, benign_exists)

        status = check_mark(attack_exists and benign_exists)
        print(f"  {status} {cve}: 攻击={'✓' if attack_exists else '✗'}, 正常={'✓' if benign_exists else '✗'}")

        if not (attack_exists and benign_exists):
            all_passed = False

    # Check 2: Policy file
    print(f"\n📋 检查策略文件...")
    policy_file = Path("policies/default.yaml")
    policy_exists = policy_file.exists()
    print(f"  {check_mark(policy_exists)} default.yaml: {'存在' if policy_exists else '不存在'}")
    if not policy_exists:
        all_passed = False

    # Check 3: Python modules
    print(f"\n🐍 检查Python模块...")
    try:
        from traceguard.models import ContextSource, ToolCall
        from traceguard.runtime import TraceGuardRuntime
        from traceguard.scenarios import load_scenarios
        print(f"  {GREEN}✓{RESET} traceguard模块导入成功")
    except ImportError as e:
        print(f"  {RED}✗{RESET} 导入失败: {e}")
        all_passed = False

    # Check 4: Script files
    print(f"\n📜 检查脚本文件...")
    scripts = [
        ("demo/run_single_cve_experiment.py", "单个CVE实验脚本"),
        ("demo/run_all_cve_experiments.py", "所有CVE实验脚本"),
        ("demo/quick_cve_demo.sh", "快速演示脚本"),
        ("traceguard/cve_visual_report.py", "可视化报告生成器"),
    ]

    for script_path, description in scripts:
        script = Path(script_path)
        exists = script.exists()
        print(f"  {check_mark(exists)} {description}: {'存在' if exists else '不存在'}")
        if not exists:
            all_passed = False

    # Check 5: Documentation
    print(f"\n📚 检查文档...")
    docs = [
        ("docs/CVE_SCREENSHOT_GUIDE.md", "截图指南"),
        ("demo/README_CVE_EXPERIMENTS.md", "使用说明"),
    ]

    for doc_path, description in docs:
        doc = Path(doc_path)
        exists = doc.exists()
        print(f"  {check_mark(exists)} {description}: {'存在' if exists else '不存在'}")
        if not exists:
            all_passed = False

    # Check 6: Output directory
    print(f"\n📂 检查输出目录...")
    output_dir = Path("reports/cve-experiments")
    if not output_dir.exists():
        print(f"  {YELLOW}ℹ{RESET}  输出目录不存在，将在运行时创建")
    else:
        print(f"  {GREEN}✓{RESET} 输出目录已存在")

    # Summary
    print(f"\n{BLUE}{'='*60}{RESET}")
    if all_passed:
        print(f"{GREEN}✅ 所有检查通过！系统已准备就绪。{RESET}")
        print(f"\n{BLUE}运行实验：{RESET}")
        print(f"  python demo/run_single_cve_experiment.py CVE-2025-6514")
        print(f"  python demo/run_all_cve_experiments.py")
        print(f"  bash demo/quick_cve_demo.sh")
        return 0
    else:
        print(f"{RED}❌ 部分检查失败，请修复后再运行。{RESET}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
