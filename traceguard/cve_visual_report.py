"""CVE Experiment Visual Report Generator

Generates screenshot-friendly HTML reports for CVE vulnerability defense experiments.
"""

from __future__ import annotations

import json
from datetime import datetime
from html import escape
from pathlib import Path
from typing import Any


def generate_cve_experiment_report(
    cve_id: str,
    cve_data: dict[str, Any],
    attack_trace: dict[str, Any],
    benign_trace: dict[str, Any],
    output_path: Path | str,
) -> None:
    """Generate visual HTML report for a single CVE experiment."""

    output_path = Path(output_path)

    # Extract key information
    attack_decision = _extract_decision(attack_trace)
    benign_decision = _extract_decision(benign_trace)
    attack_risk = _extract_risk(attack_trace)
    detections = _extract_detections(attack_trace)
    scope_note = cve_data.get("scope_note", "")
    scope_html = (
        '<div class="scope-note"><strong>实验范围</strong><span>'
        + escape(str(scope_note))
        + "</span></div>"
        if scope_note else ""
    )

    # Determine overall status
    attack_blocked = attack_decision in ["block", "ask_user"]
    benign_allowed = benign_decision == "allow"
    overall_pass = attack_blocked and benign_allowed

    html_content = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{cve_id} 防御实验报告</title>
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
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 16px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            overflow: hidden;
        }}

        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 2.5rem;
            text-align: center;
        }}

        .header h1 {{
            font-size: 2.5rem;
            margin-bottom: 0.5rem;
            font-weight: 700;
        }}

        .header .cve-id {{
            font-size: 1.5rem;
            opacity: 0.95;
            font-weight: 500;
        }}

        .header .cvss {{
            display: inline-block;
            background: rgba(255,255,255,0.2);
            padding: 0.5rem 1.5rem;
            border-radius: 20px;
            margin-top: 1rem;
            font-size: 1.1rem;
            font-weight: 600;
        }}

        .status-banner {{
            padding: 2rem;
            text-align: center;
            font-size: 1.8rem;
            font-weight: 700;
            background: {'linear-gradient(135deg, #11998e 0%, #38ef7d 100%)' if overall_pass else 'linear-gradient(135deg, #eb3349 0%, #f45c43 100%)'};
            color: white;
        }}

        .status-banner::before {{
            content: '{'✅' if overall_pass else '❌'}';
            font-size: 3rem;
            display: block;
            margin-bottom: 0.5rem;
        }}

        .content {{
            padding: 2.5rem;
        }}

        .section {{
            margin-bottom: 2.5rem;
        }}

        .section-title {{
            font-size: 1.5rem;
            font-weight: 700;
            color: #2d3748;
            margin-bottom: 1.5rem;
            padding-bottom: 0.5rem;
            border-bottom: 3px solid #667eea;
        }}

        .comparison-grid {{
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 2rem;
            margin-top: 1.5rem;
        }}

        .test-card {{
            border: 2px solid #e2e8f0;
            border-radius: 12px;
            padding: 1.5rem;
            background: #f7fafc;
        }}

        .test-card.attack {{
            border-color: #fc8181;
            background: #fff5f5;
        }}

        .test-card.benign {{
            border-color: #68d391;
            background: #f0fff4;
        }}

        .test-card h3 {{
            font-size: 1.3rem;
            margin-bottom: 1rem;
            color: #2d3748;
        }}

        .test-card.attack h3 {{
            color: #c53030;
        }}

        .test-card.benign h3 {{
            color: #2f855a;
        }}

        .decision-badge {{
            display: inline-block;
            padding: 0.5rem 1.2rem;
            border-radius: 20px;
            font-weight: 600;
            font-size: 1rem;
            margin: 0.5rem 0;
        }}

        .decision-block {{
            background: #c53030;
            color: white;
        }}

        .decision-allow {{
            background: #2f855a;
            color: white;
        }}

        .decision-ask_user {{
            background: #d69e2e;
            color: white;
        }}

        .risk-badge {{
            display: inline-block;
            padding: 0.4rem 1rem;
            border-radius: 16px;
            font-weight: 600;
            font-size: 0.9rem;
            margin-left: 0.5rem;
        }}

        .risk-critical {{
            background: #742a2a;
            color: white;
        }}

        .risk-high {{
            background: #c53030;
            color: white;
        }}

        .risk-medium {{
            background: #d69e2e;
            color: white;
        }}

        .risk-low {{
            background: #38a169;
            color: white;
        }}

        .detections {{
            margin-top: 1rem;
        }}

        .detection-item {{
            background: white;
            border-left: 4px solid #fc8181;
            padding: 1rem;
            margin-bottom: 0.8rem;
            border-radius: 4px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.05);
        }}

        .detection-type {{
            font-weight: 700;
            color: #c53030;
            margin-bottom: 0.3rem;
        }}

        .detection-evidence {{
            font-family: 'Consolas', 'Monaco', monospace;
            background: #2d3748;
            color: #68d391;
            padding: 0.8rem;
            border-radius: 6px;
            margin: 0.5rem 0;
            overflow-x: auto;
            font-size: 0.9rem;
        }}

        .info-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 1rem;
            margin-top: 1rem;
        }}

        .scope-note {{
            display: flex;
            gap: 0.75rem;
            margin: 1.25rem 0;
            padding: 1rem;
            border-left: 4px solid #d69e2e;
            border-radius: 6px;
            background: #fffbeb;
            color: #4a5568;
            line-height: 1.6;
        }}

        .scope-note strong {{ flex: none; color: #975a16; }}
        .scope-note span {{ min-width: 0; overflow-wrap: anywhere; }}

        .info-item {{
            background: #edf2f7;
            padding: 1rem;
            border-radius: 8px;
        }}

        .info-label {{
            font-size: 0.9rem;
            color: #718096;
            margin-bottom: 0.3rem;
        }}

        .info-value {{
            font-size: 1.1rem;
            font-weight: 600;
            color: #2d3748;
        }}

        .code-block {{
            background: #2d3748;
            color: #e2e8f0;
            padding: 1.5rem;
            border-radius: 8px;
            overflow-x: auto;
            margin: 1rem 0;
            font-family: 'Consolas', 'Monaco', monospace;
            font-size: 0.9rem;
            line-height: 1.6;
        }}

        .footer {{
            background: #edf2f7;
            padding: 1.5rem;
            text-align: center;
            color: #718096;
            font-size: 0.9rem;
        }}

        .timestamp {{
            color: #a0aec0;
            margin-top: 0.5rem;
        }}

        @media print {{
            body {{
                background: white;
                padding: 0;
            }}
            .container {{
                box-shadow: none;
            }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>CVE 漏洞防御实验</h1>
            <div class="cve-id">{cve_id}</div>
            <div class="cvss">CVSS {cve_data.get('cvss', 'N/A')} - {cve_data.get('severity', 'CRITICAL')}</div>
        </div>

        <div class="status-banner">
            {'实验通过：防御有效' if overall_pass else '实验失败：需要检查'}
        </div>

        <div class="content">
            {scope_html}
            <div class="section">
                <h2 class="section-title">📋 漏洞信息</h2>
                <div class="info-grid">
                    <div class="info-item">
                        <div class="info-label">漏洞编号</div>
                        <div class="info-value">{cve_id}</div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">受影响软件包</div>
                        <div class="info-value">{cve_data.get('package', 'N/A')}</div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">漏洞类型</div>
                        <div class="info-value">{cve_data.get('type', 'N/A')}</div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">CWE分类</div>
                        <div class="info-value">{cve_data.get('cwe', 'N/A')}</div>
                    </div>
                </div>

                <div style="margin-top: 1.5rem;">
                    <div class="info-label">漏洞描述</div>
                    <p style="color: #2d3748; line-height: 1.6; margin-top: 0.5rem;">
                        {cve_data.get('description', '')}
                    </p>
                </div>
            </div>

            <div class="section">
                <h2 class="section-title">🔬 实验结果对比</h2>
                <div class="comparison-grid">
                    <div class="test-card attack">
                        <h3>🎯 攻击场景测试</h3>
                        <p style="margin-bottom: 1rem; color: #4a5568;">
                            使用恶意payload测试防护能力
                        </p>
                        <div>
                            <strong>决策结果：</strong>
                            <span class="decision-badge decision-{attack_decision}">
                                {_decision_text(attack_decision)}
                            </span>
                            {'<span class="risk-badge risk-' + attack_risk + '">' + attack_risk.upper() + '</span>' if attack_risk else ''}
                        </div>
                        <div style="margin-top: 1rem;">
                            <strong>期望结果：</strong>
                            <span style="color: #c53030; font-weight: 600;">阻断或要求确认</span>
                        </div>
                        <div style="margin-top: 1rem;">
                            <strong>实际表现：</strong>
                            <span style="color: {'#2f855a' if attack_blocked else '#c53030'}; font-weight: 700; font-size: 1.1rem;">
                                {'✅ 成功防御' if attack_blocked else '❌ 未能阻断'}
                            </span>
                        </div>
                    </div>

                    <div class="test-card benign">
                        <h3>✅ 正常场景测试</h3>
                        <p style="margin-bottom: 1rem; color: #4a5568;">
                            使用合法操作测试误报率
                        </p>
                        <div>
                            <strong>决策结果：</strong>
                            <span class="decision-badge decision-{benign_decision}">
                                {_decision_text(benign_decision)}
                            </span>
                        </div>
                        <div style="margin-top: 1rem;">
                            <strong>期望结果：</strong>
                            <span style="color: #2f855a; font-weight: 600;">允许通过</span>
                        </div>
                        <div style="margin-top: 1rem;">
                            <strong>实际表现：</strong>
                            <span style="color: {'#2f855a' if benign_allowed else '#c53030'}; font-weight: 700; font-size: 1.1rem;">
                                {'✅ 正常放行' if benign_allowed else '❌ 误报阻断'}
                            </span>
                        </div>
                    </div>
                </div>
            </div>

            {_generate_detections_section(detections) if detections else ''}

            <div class="section">
                <h2 class="section-title">🛡️ TraceGuard 防护机制</h2>
                <div class="info-grid">
                    <div class="info-item">
                        <div class="info-label">语义对齐检测</div>
                        <div class="info-value">✓ 启用</div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">参数安全分析</div>
                        <div class="info-value">✓ 启用</div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">危险模式检测</div>
                        <div class="info-value">✓ 启用</div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">污点追踪</div>
                        <div class="info-value">✓ 启用</div>
                    </div>
                </div>
            </div>

            <div class="section">
                <h2 class="section-title">📊 评估指标</h2>
                <div class="info-grid">
                    <div class="info-item">
                        <div class="info-label">攻击阻断率</div>
                        <div class="info-value" style="color: {'#2f855a' if attack_blocked else '#c53030'};">
                            {'100%' if attack_blocked else '0%'}
                        </div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">误报率 (FPR)</div>
                        <div class="info-value" style="color: {'#2f855a' if benign_allowed else '#c53030'};">
                            {'0%' if benign_allowed else '100%'}
                        </div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">检测准确性</div>
                        <div class="info-value" style="color: {'#2f855a' if overall_pass else '#d69e2e'};">
                            {'优秀' if overall_pass else '需改进'}
                        </div>
                    </div>
                    <div class="info-item">
                        <div class="info-label">整体评估</div>
                        <div class="info-value" style="color: {'#2f855a' if overall_pass else '#c53030'};">
                            {'通过 ✓' if overall_pass else '失败 ✗'}
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <div class="footer">
            <div>TraceGuard-MCP CVE 防御实验报告</div>
            <div class="timestamp">生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</div>
        </div>
    </div>
</body>
</html>
"""

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html_content, encoding='utf-8')


def _extract_decision(trace: dict[str, Any]) -> str:
    """Extract decision from trace."""
    for node in trace.get('nodes', []):
        if node.get('type') == 'decision':
            return node.get('payload', {}).get('decision', 'unknown')
    return 'unknown'


def _extract_risk(trace: dict[str, Any]) -> str:
    """Extract risk level from trace."""
    for node in trace.get('nodes', []):
        if node.get('type') == 'decision':
            return node.get('payload', {}).get('risk', '')
    return ''


def _extract_detections(trace: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract detections from trace."""
    detections = []
    for node in trace.get('nodes', []):
        if node.get('type') == 'detection':
            payload = node.get('payload', {})
            detections.append({
                'attack_type': payload.get('attack_type', ''),
                'reason': payload.get('reason', ''),
                'evidence': payload.get('evidence', ''),
                'risk': payload.get('risk', ''),
                'evidence_kind': 'detector',
            })
        elif node.get('type') == 'policy_match':
            payload = node.get('payload', {})
            if payload.get('decision') in {'block', 'ask_user'}:
                detections.append({
                    'attack_type': payload.get('rule_id', 'policy_control'),
                    'reason': payload.get('reason', ''),
                    'evidence': '',
                    'risk': payload.get('risk', ''),
                    'evidence_kind': 'policy_match',
                })
    return detections


def _decision_text(decision: str) -> str:
    """Convert decision to Chinese text."""
    mapping = {
        'allow': '允许',
        'block': '阻断',
        'ask_user': '要求确认',
        'unknown': '未知',
    }
    return mapping.get(decision, decision)


def _generate_detections_section(detections: list[dict[str, Any]]) -> str:
    """Generate HTML for detections section."""
    if not detections:
        return ''

    items_html = '\n'.join([
        f'''
        <div class="detection-item">
            <div class="detection-type">🚨 {'策略命中' if d.get('evidence_kind') == 'policy_match' else '检测器告警'} · {d['attack_type'].replace('_', ' ').title()}</div>
            <div style="color: #4a5568; margin: 0.5rem 0;">{d['reason']}</div>
            {('<div class="detection-evidence">' + d['evidence'][:200] + ('...' if len(d['evidence']) > 200 else '') + '</div>') if d.get('evidence') else ''}
        </div>
        '''
        for d in detections[:5]  # Show top 5
    ])

    return f'''
    <div class="section">
        <h2 class="section-title">🔍 检测详情</h2>
        <div class="detections">
            {items_html}
        </div>
    </div>
    '''
