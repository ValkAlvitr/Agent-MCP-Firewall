#!/usr/bin/env bash
# Quick CVE Defense Demo
# 快速CVE防御演示 - 运行一个CVE实验并打开HTML报告

set -euo pipefail

echo "╔════════════════════════════════════════════════════════════╗"
echo "║        TraceGuard CVE 防御实验 - 快速演示                 ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""

# Default CVE to demo
CVE_ID="${1:-CVE-2025-6514}"

echo "🎯 演示 CVE: ${CVE_ID}"
echo "   CVSS 9.6 (CRITICAL) - Command Injection"
echo ""
echo "───────────────────────────────────────────────────────────"
echo ""

# Run single CVE experiment
echo "▶ 步骤 1/3: 运行防御实验..."
python3 demo/run_single_cve_experiment.py "${CVE_ID}"

echo ""
echo "───────────────────────────────────────────────────────────"
echo ""
echo "▶ 步骤 2/3: 生成报告完成"
echo ""

# Find the report
REPORT_PATH="reports/cve-experiments/${CVE_ID}/${CVE_ID}-report.html"

if [[ ! -f "${REPORT_PATH}" ]]; then
    echo "❌ 错误: 报告文件未找到"
    exit 1
fi

echo "✅ 实验完成！"
echo ""
echo "───────────────────────────────────────────────────────────"
echo ""
echo "▶ 步骤 3/3: 打开HTML报告..."
echo ""
echo "📄 报告位置: ${REPORT_PATH}"
echo ""

# Try to open in browser
if command -v xdg-open > /dev/null; then
    echo "🌐 在浏览器中打开..."
    xdg-open "${REPORT_PATH}" 2>/dev/null || true
elif command -v open > /dev/null; then
    echo "🌐 在浏览器中打开..."
    open "${REPORT_PATH}" 2>/dev/null || true
elif command -v start > /dev/null; then
    echo "🌐 在浏览器中打开..."
    start "${REPORT_PATH}" 2>/dev/null || true
else
    echo "💡 请手动在浏览器中打开以下文件:"
    echo "   file://$(cd "$(dirname "${REPORT_PATH}")" && pwd)/$(basename "${REPORT_PATH}")"
fi

echo ""
echo "╔════════════════════════════════════════════════════════════╗"
echo "║  📸 截图提示:                                              ║"
echo "║  1. 截取完整的HTML报告页面                                 ║"
echo "║  2. 重点截取"实验结果对比"部分                            ║"
echo "║  3. 截取"检测详情"展示防御机制                            ║"
echo "╚════════════════════════════════════════════════════════════╝"
echo ""
echo "运行其他CVE实验:"
echo "  bash demo/quick_cve_demo.sh CVE-2025-5277"
echo "  bash demo/quick_cve_demo.sh CVE-2025-65513"
echo ""
echo "运行所有5个CVE:"
echo "  python demo/run_all_cve_experiments.py"
echo ""
