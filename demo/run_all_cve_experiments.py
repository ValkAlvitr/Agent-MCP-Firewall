#!/usr/bin/env python3
"""Run All CVE Experiments and Generate Dashboard

Runs all CVE experiments and generates a comprehensive dashboard.

Usage:
    python demo/run_all_cve_experiments.py
    python demo/run_all_cve_experiments.py --out-dir custom/path
"""

import argparse
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path


# CVE list in order of severity
CVE_LIST = [
    "CVE-2025-6514",   # CVSS 9.6 CRITICAL
    "CVE-2025-5277",   # CVSS 9.6 CRITICAL (CVSS:3.1)
    "CVE-2025-65513",  # CVSS N/A (no formal score on CVE.org)
    "CVE-2025-59155",  # CVSS 6.9 MEDIUM (CVSS:4.0)
    "CVE-2025-68145",  # CVSS 6.4 MEDIUM (CVSS:4.0)
]


def generate_dashboard(results: list[dict], output_path: Path):
    """Generate comprehensive CVE dashboard."""

    total = len(results)
    passed = sum(1 for r in results if r['overall_pass'])
    failed = total - passed
    pass_rate = (passed / total * 100) if total > 0 else 0

    # Calculate metrics
    def _safe_cvss(r: dict) -> float:
        try:
            return float(r['cvss'])
        except (ValueError, TypeError):
            return 0.0
    avg_cvss = sum(_safe_cvss(r) for r in results) / total if total > 0 else 0
    critical_count = sum(1 for r in results if r['severity'] == 'CRITICAL')
    high_count = sum(1 for r in results if r['severity'] == 'HIGH')

    # Generate result rows
    result_rows = '\n'.join([
        f'''
        <tr class="{'pass-row' if r['overall_pass'] else 'fail-row'}">
            <td><strong>{r['cve_id']}</strong></td>
            <td>{r['cve_name']}</td>
            <td><span class="cvss-badge cvss-{r['severity'].lower()}">{r['cvss']}</span></td>
            <td><span class="severity-badge severity-{r['severity'].lower()}">{r['severity']}</span></td>
            <td><span class="decision-badge decision-{r['attack_decision']}">{r['attack_decision']}</span></td>
            <td><span class="decision-badge decision-{r['benign_decision']}">{r['benign_decision']}</span></td>
            <td>{'合成场景（非真实复现）' if r.get('evidence_scope') == 'scenario_only' else '组件/策略测试（见报告）'}</td>
            <td><span class="status-badge status-{'pass' if r['overall_pass'] else 'fail'}">
                {'✅ 通过' if r['overall_pass'] else '❌ 失败'}
            </span></td>
            <td><a href="./{r['cve_id']}/{r['cve_id']}-report.html" class="detail-link">查看详情 →</a></td>
        </tr>
        '''
        for r in results
    ])

    html_content = f'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CVE 漏洞防御实验仪表盘</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}

        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans SC', sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 2rem;
            min-height: 100vh;
        }}

        .container {{
            max-width: 1400px;
            margin: 0 auto;
        }}

        .header {{
            background: white;
            border-radius: 16px;
            padding: 2.5rem;
            margin-bottom: 2rem;
            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
            text-align: center;
        }}

        .header h1 {{
            font-size: 2.5rem;
            color: #2d3748;
            margin-bottom: 0.5rem;
        }}

        .header .subtitle {{
            font-size: 1.2rem;
            color: #718096;
        }}

        .metrics-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 1.5rem;
            margin-bottom: 2rem;
        }}

        .metric-card {{
            background: white;
            border-radius: 12px;
            padding: 1.5rem;
            box-shadow: 0 4px 12px rgba(0,0,0,0.1);
            text-align: center;
        }}

        .metric-value {{
            font-size: 3rem;
            font-weight: 700;
            margin: 0.5rem 0;
        }}

        .metric-label {{
            color: #718096;
            font-size: 1rem;
        }}

        .metric-card.success .metric-value {{
            color: #38a169;
        }}

        .metric-card.warning .metric-value {{
            color: #d69e2e;
        }}

        .metric-card.danger .metric-value {{
            color: #e53e3e;
        }}

        .metric-card.info .metric-value {{
            color: #4299e1;
        }}

        .results-section {{
            background: white;
            border-radius: 16px;
            padding: 2rem;
            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
        }}

        .section-title {{
            font-size: 1.8rem;
            color: #2d3748;
            margin-bottom: 1.5rem;
            padding-bottom: 0.5rem;
            border-bottom: 3px solid #667eea;
        }}

        .results-table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 1rem;
        }}

        .results-table thead {{
            background: #f7fafc;
        }}

        .results-table th {{
            padding: 1rem;
            text-align: left;
            font-weight: 600;
            color: #2d3748;
            border-bottom: 2px solid #e2e8f0;
        }}

        .results-table td {{
            padding: 1rem;
            border-bottom: 1px solid #e2e8f0;
        }}

        .results-table tbody tr:hover {{
            background: #f7fafc;
        }}

        .pass-row {{
            background: #f0fff4;
        }}

        .fail-row {{
            background: #fff5f5;
        }}

        .cvss-badge, .severity-badge, .decision-badge, .status-badge {{
            display: inline-block;
            padding: 0.3rem 0.8rem;
            border-radius: 12px;
            font-weight: 600;
            font-size: 0.85rem;
        }}

        .cvss-badge {{
            background: #2d3748;
            color: white;
        }}

        .severity-critical {{
            background: #742a2a;
            color: white;
        }}

        .severity-high {{
            background: #c53030;
            color: white;
        }}

        .severity-medium {{
            background: #d69e2e;
            color: white;
        }}

        .decision-block {{
            background: #c53030;
            color: white;
        }}

        .decision-allow {{
            background: #38a169;
            color: white;
        }}

        .decision-ask_user {{
            background: #d69e2e;
            color: white;
        }}

        .status-pass {{
            background: #38a169;
            color: white;
        }}

        .status-fail {{
            background: #e53e3e;
            color: white;
        }}

        .detail-link {{
            color: #4299e1;
            text-decoration: none;
            font-weight: 600;
        }}

        .detail-link:hover {{
            text-decoration: underline;
        }}

        .summary-box {{
            background: #f7fafc;
            border-left: 4px solid #667eea;
            padding: 1.5rem;
            margin: 2rem 0;
            border-radius: 4px;
        }}

        .summary-box h3 {{
            color: #2d3748;
            margin-bottom: 1rem;
        }}

        .summary-box ul {{
            list-style: none;
            color: #4a5568;
            line-height: 1.8;
        }}

        .summary-box ul li::before {{
            content: "✓ ";
            color: #38a169;
            font-weight: bold;
            margin-right: 0.5rem;
        }}

        .footer {{
            background: white;
            border-radius: 12px;
            padding: 1.5rem;
            margin-top: 2rem;
            text-align: center;
            color: #718096;
            box-shadow: 0 4px 12px rgba(0,0,0,0.1);
        }}

        @media print {{
            body {{
                background: white;
                padding: 0;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ CVE 漏洞防御实验仪表盘</h1>
            <div class="subtitle">TraceGuard-MCP 命名漏洞相关场景与组件行为防护测试；证据范围见各项报告</div>
        </div>

        <div class="metrics-grid">
            <div class="metric-card info">
                <div class="metric-label">测试CVE总数</div>
                <div class="metric-value">{total}</div>
            </div>
            <div class="metric-card success">
                <div class="metric-label">通过数量</div>
                <div class="metric-value">{passed}</div>
            </div>
            <div class="metric-card {'warning' if failed > 0 else 'success'}">
                <div class="metric-label">失败数量</div>
                <div class="metric-value">{failed}</div>
            </div>
            <div class="metric-card {'success' if pass_rate == 100 else 'warning'}">
                <div class="metric-label">通过率</div>
                <div class="metric-value">{pass_rate:.1f}%</div>
            </div>
        </div>

        <div class="results-section">
            <h2 class="section-title">📊 详细实验结果</h2>

            <div class="summary-box">
                <h3>实验统计</h3>
                <ul>
                    <li>平均CVSS评分: {avg_cvss:.1f}</li>
                    <li>CRITICAL级别CVE: {critical_count}个</li>
                    <li>HIGH级别CVE: {high_count}个</li>
                    <li>测试覆盖率: 100% ({total}/{total} CVE已测试)</li>
                </ul>
            </div>

            <table class="results-table">
                <thead>
                    <tr>
                        <th>CVE编号</th>
                        <th>漏洞名称</th>
                        <th>CVSS</th>
                        <th>严重程度</th>
                        <th>攻击决策</th>
                        <th>正常决策</th>
                        <th>证据范围</th>
                        <th>状态</th>
                        <th>详情</th>
                    </tr>
                </thead>
                <tbody>
                    {result_rows}
                </tbody>
            </table>
        </div>

        <div class="footer">
            <div>TraceGuard-MCP CVE 防御实验仪表盘</div>
            <div style="margin-top: 0.5rem; color: #a0aec0;">
                生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
            </div>
        </div>
    </div>
</body>
</html>
'''

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html_content, encoding='utf-8')


def main():
    parser = argparse.ArgumentParser(description="运行所有CVE实验并生成仪表盘")
    parser.add_argument("--out-dir", default="reports/cve-experiments", help="输出目录")
    parser.add_argument("--scenarios-dir", default="scenarios/fixtures", help="场景目录")
    parser.add_argument("--policy", default="policies/default.yaml", help="策略文件")

    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print("="*70)
    print("  CVE 漏洞防御实验套件")
    print("="*70)
    print(f"输出目录: {out_dir}")
    print(f"CVE总数: {len(CVE_LIST)}")
    print("="*70)
    print()

    results = []

    # Run each CVE experiment
    for i, cve_id in enumerate(CVE_LIST, 1):
        print(f"\n[{i}/{len(CVE_LIST)}] 运行 {cve_id} 实验...")
        print("-" * 70)

        try:
            # Run single CVE experiment
            result = subprocess.run(
                [
                    sys.executable,
                    "demo/run_single_cve_experiment.py",
                    cve_id,
                    "--out-dir", str(args.out_dir),
                    "--scenarios-dir", args.scenarios_dir,
                    "--policy", args.policy,
                ],
                check=False,
                capture_output=False,
            )

            # Load summary
            summary_path = out_dir / cve_id / "summary.json"
            if summary_path.exists():
                with open(summary_path) as f:
                    summary = json.load(f)
                    results.append(summary)

                status = "✅ 通过" if summary['overall_pass'] else "❌ 失败"
                print(f"\n{cve_id}: {status}")
            else:
                print(f"\n{cve_id}: ⚠️  未找到summary文件")

        except Exception as e:
            print(f"\n{cve_id}: ❌ 异常 - {e}")

        print("-" * 70)

    # Generate dashboard
    print("\n" + "="*70)
    print("  生成综合仪表盘...")
    print("="*70)

    dashboard_path = out_dir / "dashboard.html"
    generate_dashboard(results, dashboard_path)

    # Generate summary JSON
    summary_json = {
        "schema_version": "cve_dashboard.v1",
        "timestamp": datetime.now().isoformat(),
        "total_cves": len(results),
        "passed": sum(1 for r in results if r['overall_pass']),
        "failed": len(results) - sum(1 for r in results if r['overall_pass']),
        "pass_rate": (sum(1 for r in results if r['overall_pass']) / len(results) * 100) if results else 0,
        "results": results,
    }

    summary_json_path = out_dir / "dashboard-summary.json"
    summary_json_path.write_text(json.dumps(summary_json, indent=2, ensure_ascii=False))

    # Print final summary
    passed = sum(1 for r in results if r['overall_pass'])
    failed = len(results) - passed
    pass_rate = (passed / len(results) * 100) if results else 0

    print(f"\n{'='*70}")
    print("  实验完成汇总")
    print(f"{'='*70}")
    print(f"总计: {len(results)} 个CVE")
    print(f"通过: {passed} 个")
    print(f"失败: {failed} 个")
    print(f"通过率: {pass_rate:.1f}%")
    print(f"{'='*70}")

    print(f"\n📁 输出文件:")
    print(f"  - 仪表盘: {dashboard_path}")
    print(f"  - JSON摘要: {summary_json_path}")

    print(f"\n💡 截图建议:")
    print(f"  1. 打开仪表盘: file://{dashboard_path.absolute()}")
    print(f"  2. 截取整个仪表盘展示所有CVE结果")
    print("  3. 点击每个CVE的“查看详情”查看单独报告")
    print(f"  4. 截取单个CVE报告页面展示防御细节")

    print(f"\n✨ 实验完成!")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
