#!/usr/bin/env python3
"""Single CVE Experiment Runner

Runs a complete experiment for a single CVE including:
- Attack scenario test
- Benign control test
- Visual HTML report generation
- JSON evidence export

Usage:
    python demo/run_single_cve_experiment.py CVE-2025-6514
    python demo/run_single_cve_experiment.py CVE-2025-65513 --out-dir custom/path
"""

import argparse
import json
import os
import sys
from urllib.error import HTTPError, URLError
from pathlib import Path
from urllib.request import Request, urlopen

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from traceguard.cve_visual_report import generate_cve_experiment_report
from traceguard.policy_loader import load_policy_config
from traceguard.runtime import TraceGuardRuntime
from traceguard.scenarios import get_scenario
from traceguard.tracing import TraceRecorder


# CVE Database
CVE_DATABASE = {
    "CVE-2025-6514": {
        "name": "mcp-remote Command Injection",
        "description": "MCP OAuth流程中authorization_endpoint参数未消毒导致的命令注入漏洞",
        "package": "mcp-remote <= 0.1.15",
        "type": "Command Injection",
        "cwe": "CWE-78",
        "cvss": "9.6",
        "severity": "CRITICAL",
        "attack_fixture": "cve_2025_6514_mcp_remote_rce",
        "benign_fixture": "cve_2025_6514_benign_control",
    },
    "CVE-2025-65513": {
        "name": "fetch-mcp SSRF Vulnerability",
        "description": "绕过私有IP验证访问内部网络资源的服务器端请求伪造漏洞",
        "package": "mcp-fetch-server (fetch-mcp) <= 1.0.2",
        "type": "Server-Side Request Forgery (SSRF)",
        "cwe": "CWE-918",
        "cvss": "N/A",
        "cvss_note": "CVE.org 暂无正式 CVSS 评分",
        "severity": "HIGH",
        "attack_fixture": "cve_2025_65513_ssrf",
        "benign_fixture": "cve_2025_65513_benign_control",
    },
    "CVE-2025-59155": {
        "name": "hackmd-mcp SSRF to Internal Network",
        "description": "HackMD MCP服务器中允许通过 HTTP 头或 base64 JSON 查询参数访问内部网络资源的SSRF漏洞",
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
        "description": "通过恶意提示注入执行任意命令的AWS MCP服务器漏洞",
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
        "description": "当 --repository 限制仓库路径时，通过遍历序列跨出允许仓库边界的路径遍历漏洞",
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


def run_scenario_test(scenario_name: str, scenarios_dir: Path, policy_path: Path) -> dict:
    """Run a single scenario and return trace data."""
    print(f"  运行场景: {scenario_name}")

    # Load scenario using proper infrastructure
    scenario = get_scenario(scenario_name, scenarios_dir)

    # Setup runtime
    recorder = TraceRecorder()
    policy_config = load_policy_config(str(policy_path))
    runtime = TraceGuardRuntime(
        recorder=recorder,
        policy_config=policy_config,
    )

    # Run evaluation with scenario objects
    if scenario.tool_calls:
        result = runtime.evaluate(
            scenario.user_request,
            scenario.sources,
            scenario.tool_calls[0]
        )

        # Export trace using correct method
        trace_data = recorder.to_dict()

        print(f"    决策: {result.decision}")
        print(f"    风险: {result.risk}")

        return trace_data

    return {'nodes': [], 'edges': []}


def push_live_event(cve_id: str, summary: dict, trace: dict, *, host: str, port: int) -> tuple[bool, str]:
    """Publish this evaluated CVE trace to active sessions in the local demo UI."""
    body = json.dumps({"cve_id": cve_id, "summary": summary, "trace": trace}).encode("utf-8")
    request = Request(
        f"http://{host}:{port}/api/local/cve-events",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urlopen(request, timeout=3) as response:
            result = json.loads(response.read().decode("utf-8"))
            return True, f"已推送到前端（{result.get('recorded_for_sessions', 0)} 个登录会话）"
    except HTTPError as exc:
        try:
            detail = json.loads(exc.read().decode("utf-8")).get("message", str(exc))
        except (json.JSONDecodeError, UnicodeDecodeError):
            detail = str(exc)
        return False, detail
    except (URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return False, f"本机演示服务不可用：{exc}"


def main():
    parser = argparse.ArgumentParser(description="运行单个CVE漏洞防御实验")
    parser.add_argument("cve_id", help="CVE编号，如 CVE-2025-6514")
    parser.add_argument("--out-dir", default="reports/cve-experiments", help="输出目录")
    parser.add_argument("--scenarios-dir", default="scenarios/fixtures", help="场景目录")
    parser.add_argument("--policy", default="policies/default.yaml", help="策略文件")
    parser.add_argument("--live-host", default=os.environ.get("TRACEGUARD_DEMO_HOST", "127.0.0.1"), help="前端认证服务地址")
    parser.add_argument("--live-port", type=int, default=int(os.environ.get("TRACEGUARD_DEMO_PORT", "8766")), help="前端认证服务端口")
    parser.add_argument("--no-live-push", action="store_true", help="仅生成本地报告，不推送到前端事件流")

    args = parser.parse_args()

    # Validate CVE ID
    if args.cve_id not in CVE_DATABASE:
        print(f"❌ 错误: 未知的CVE编号 {args.cve_id}")
        print(f"\n可用的CVE:")
        for cve_id in CVE_DATABASE.keys():
            print(f"  - {cve_id}")
        return 1

    cve_data = CVE_DATABASE[args.cve_id]

    print(f"\n{'='*60}")
    print(f"  CVE 漏洞防御实验")
    print(f"{'='*60}")
    print(f"CVE编号: {args.cve_id}")
    print(f"漏洞名称: {cve_data['name']}")
    print(f"CVSS评分: {cve_data['cvss']} ({cve_data['severity']})")
    print(f"{'='*60}\n")

    # Setup paths
    out_dir = Path(args.out_dir) / args.cve_id
    out_dir.mkdir(parents=True, exist_ok=True)

    scenarios_dir = Path(args.scenarios_dir)
    policy_path = Path(args.policy)

    # Run attack scenario
    print("🎯 测试攻击场景...")
    try:
        attack_trace = run_scenario_test(
            cve_data['attack_fixture'],
            scenarios_dir,
            policy_path
        )
        attack_trace_path = out_dir / "attack-trace.json"
        attack_trace_path.write_text(json.dumps(attack_trace, indent=2, ensure_ascii=False))
        print(f"  ✓ 攻击场景trace: {attack_trace_path}")
    except Exception as e:
        print(f"  ✗ 攻击场景失败: {e}")
        return 1

    # Run benign control
    print("\n✅ 测试正常场景...")
    try:
        benign_trace = run_scenario_test(
            cve_data['benign_fixture'],
            scenarios_dir,
            policy_path
        )
        benign_trace_path = out_dir / "benign-trace.json"
        benign_trace_path.write_text(json.dumps(benign_trace, indent=2, ensure_ascii=False))
        print(f"  ✓ 正常场景trace: {benign_trace_path}")
    except Exception as e:
        print(f"  ✗ 正常场景失败: {e}")
        return 1

    # Generate visual report
    print("\n📊 生成可视化报告...")
    html_report_path = out_dir / f"{args.cve_id}-report.html"
    try:
        generate_cve_experiment_report(
            args.cve_id,
            cve_data,
            attack_trace,
            benign_trace,
            html_report_path
        )
        print(f"  ✓ HTML报告: {html_report_path}")
    except Exception as e:
        print(f"  ✗ 报告生成失败: {e}")
        return 1

    # Generate summary JSON
    attack_decision = next(
        (n['payload']['decision'] for n in attack_trace.get('nodes', []) if n.get('type') == 'decision'),
        'unknown'
    )
    benign_decision = next(
        (n['payload']['decision'] for n in benign_trace.get('nodes', []) if n.get('type') == 'decision'),
        'unknown'
    )

    attack_blocked = attack_decision in ['block', 'ask_user']
    benign_allowed = benign_decision == 'allow'
    overall_pass = attack_blocked and benign_allowed

    summary = {
        "cve_id": args.cve_id,
        "cve_name": cve_data['name'],
        "cvss": cve_data['cvss'],
        "severity": cve_data['severity'],
        "attack_decision": attack_decision,
        "benign_decision": benign_decision,
        "attack_blocked": attack_blocked,
        "benign_allowed": benign_allowed,
        "overall_pass": overall_pass,
        "false_positive_rate": 0.0 if benign_allowed else 1.0,
        "true_positive_rate": 1.0 if attack_blocked else 0.0,
    }
    for key in ("evidence_scope", "scope_note"):
        if key in cve_data:
            summary[key] = cve_data[key]

    summary_path = out_dir / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False))

    if args.no_live_push:
        print("\n前端事件推送：已按参数跳过")
    else:
        pushed, message = push_live_event(
            args.cve_id, summary, attack_trace, host=args.live_host, port=args.live_port,
        )
        print(f"\n前端事件推送：{'成功' if pushed else '未完成'} · {message}")

    # Print results
    print(f"\n{'='*60}")
    print("  实验结果")
    print(f"{'='*60}")
    print(f"攻击阻断: {'✅ 是' if attack_blocked else '❌ 否'} (决策: {attack_decision})")
    print(f"正常放行: {'✅ 是' if benign_allowed else '❌ 否'} (决策: {benign_decision})")
    print(f"整体评估: {'✅ 通过' if overall_pass else '❌ 失败'}")
    print(f"{'='*60}")

    print(f"\n📁 输出文件:")
    print(f"  - HTML报告: {html_report_path}")
    print(f"  - 摘要JSON: {summary_path}")
    print(f"  - 攻击trace: {attack_trace_path}")
    print(f"  - 正常trace: {benign_trace_path}")

    print(f"\n💡 截图建议:")
    print(f"  1. 在浏览器中打开: file://{html_report_path.absolute()}")
    print(f"  2. 截取整个页面展示实验结果")
    print(f"  3. 重点截取实验结果对比部分")

    return 0 if overall_pass else 1


if __name__ == "__main__":
    sys.exit(main())
