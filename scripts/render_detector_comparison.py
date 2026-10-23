#!/usr/bin/env python3
"""Render measured comparison JSON as a standalone HTML report and exportable plots."""
from __future__ import annotations

import argparse
import base64
import html
import json
from pathlib import Path


def comparison_names(systems: dict) -> list[str]:
    labels = {
        "traceguard": "TraceGuard规则",
        "protectai_deberta_v3_base_prompt_injection_v2": "ProtectAI v2 (ONNX)",
        "traceguard_rules_plus_protectai": "TraceGuard规则＋语义",
    }
    return [labels.get(key, key) for key in systems]


def render(report_path: Path, output: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib import font_manager

    available_fonts = {font.name for font in font_manager.fontManager.ttflist}
    for candidate in ("Noto Sans CJK SC", "Noto Sans CJK JP", "Noto Serif CJK JP"):
        if candidate in available_fonts:
            plt.rcParams["font.sans-serif"] = [candidate, "DejaVu Sans"]
            break

    report = json.loads(report_path.read_text(encoding="utf-8"))
    if report["schema_version"] != "traceguard_prompt_injection_detector_comparison.v2":
        raise ValueError("Expected deduplicated base/enhanced v2 report")
    systems = report["systems"]
    names = comparison_names(systems)
    metrics = [systems[key]["metrics"] for key in systems]
    output.parent.mkdir(parents=True, exist_ok=True)
    figure, axes = plt.subplots(1, 3, figsize=(13, 4.4), constrained_layout=True)
    colors = ["#2563eb", "#d97706", "#059669"]
    panels = [
        ("base 攻击检出率（越高越好）", [m["cohorts"]["base"]["recall"] * 100 for m in metrics], "%", False),
        ("正常文本误报率（越低越好）", [m["cohorts"]["base"]["false_positive_rate"] * 100 for m in metrics], "%", False),
        ("base 组 p95 延迟（越低越好）", [m["cohorts"]["base"]["latency_ms"]["p95"] for m in metrics], "毫秒（对数刻度）", True),
    ]
    for axis, (title, values, ylabel, logarithmic) in zip(axes, panels):
        bars = axis.bar(names, values, color=colors, width=0.58)
        axis.set_title(title)
        axis.set_ylabel(ylabel)
        axis.grid(axis="y", alpha=0.18)
        axis.set_axisbelow(True)
        if logarithmic:
            axis.set_yscale("log")
            axis.set_ylim(min(values) / 2, max(values) * 4)
        else:
            axis.set_ylim(0, 110)
        for bar, value in zip(bars, values):
            axis.annotate(f"{value:.2f}", (bar.get_x() + bar.get_width() / 2, value),
                          xytext=(0, 5), textcoords="offset points", ha="center")
    figure.suptitle("同机公开文本回放｜只测文本检测层｜单次全量测量", fontsize=12)
    image_path = output.with_suffix(".png")
    figure.savefig(image_path, dpi=180)
    figure.savefig(output.with_suffix(".svg"))
    plt.close(figure)
    image_b64 = base64.b64encode(image_path.read_bytes()).decode("ascii")

    def table(cohort):
        lines = []
        for name, system in zip(names, metrics):
            value = system["cohorts"][cohort]
            percentages = "".join(f"<td>{value[key] * 100:.2f}%</td>" for key in (
                "accuracy", "precision", "recall", "f1", "false_positive_rate"
            ))
            lines.append(f"<tr><td>{html.escape(name)}</td>{percentages}"
                         f"<td>{value['latency_ms']['p50']:.2f}</td>"
                         f"<td>{value['latency_ms']['p95']:.2f}</td>"
                         f"<td>{value['throughput_samples_per_second']:.2f}</td></tr>")
        return "<table><thead><tr><th>检测器</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th><th>FPR</th><th>p50 ms</th><th>p95 ms</th><th>样本/秒</th></tr></thead><tbody>" + "".join(lines) + "</tbody></table>"

    base_rows = table("base")
    enhanced_rows = table("enhanced")
    hardware = html.escape(str(report["measurement"]["hardware"]["cpu_model"]))
    hybrid_note = (
        '<p class="note">“规则＋语义”使用与 ProtectAI 基线相同的分类模型，是融合方式的消融对照；'
        '不能作为独立模型优于 ProtectAI 的证据，也不包含 Runtime 工具策略。</p>'
        if "traceguard_rules_plus_protectai" in systems else ""
    )
    output.write_text(f'''<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>提示注入检测同类比较</title>
<style>body{{font:16px/1.7 system-ui,sans-serif;max-width:1200px;margin:40px auto;padding:0 24px;color:#172033}}h1,h2{{line-height:1.3}}table{{border-collapse:collapse;width:100%;font-size:14px}}td,th{{padding:10px;border:1px solid #dde3ed;text-align:right}}th:first-child,td:first-child{{text-align:left}}th{{background:#edf3fa}}img{{width:100%}}.note{{background:#f4f6fa;padding:16px;border-left:4px solid #2563eb}}a{{color:#1d4ed8}}</style>
<h1>提示注入检测：准确率、误报率与处理速度</h1>
{hybrid_note}
<p class="note">同一台机器、同一批公开文本，对比 TraceGuard 文本检测与 ProtectAI DeBERTa v3 v2 ONNX。
这里衡量“文本是否含注入”，不代表 Agent 完整防御成功率，也不是正式 blind-v1。</p>
<p>共 2,464 条不同文本：InjecAgent base/enhanced 各 1,054 条攻击；去重用户任务 17 条与 NotInject 339 条良性。
base 和 enhanced 分别与同一组 356 条良性计分；两个评测组不可视为独立证据。</p>
<p><strong>主要发现：</strong>去掉显式增强前缀后，TraceGuard 的独立文本规则扫描存在明显漏报。
它处理快、误报少，但检出率低于本次模型基线；下一步应增强任务上下文与语义越权识别，并在新保留集验证。</p>
<img alt="攻击检出率、良性误报率和 p95 延迟比较" src="data:image/png;base64,{image_b64}">
<h2>主对照：base 攻击 + 良性文本</h2>{base_rows}
<h2>对照组：带显式增强指令的 enhanced 攻击 + 相同良性文本</h2>{enhanced_rows}
<p>Accuracy：总判对率；Precision：告警里真攻击的比例；Recall：攻击检出率；FPR：正常文本误报率。
单看 Accuracy 会受样本比例影响；应该同时看 Recall、F1 和 FPR。</p>
<h2>公开研究怎样报告类似项目</h2>
<p>ACL 2025 PIGuard 论文 Table 1 提供了同一篇研究中的另一组对照。以下是论文报告值，未在本机重测，不能与上表混排。</p>
<table><tr><th>论文对象</th><th>正常判对率</th><th>攻击检出率</th><th>NotInject 判对率</th><th>三类均值</th><th>论文推理 ms</th></tr>
<tr><td>ProtectAI v2</td><td>86.20%</td><td>48.60%</td><td>57.23%</td><td>64.01%</td><td>15.77</td></tr>
<tr><td>初代 PromptGuard</td><td>26.82%</td><td>97.10%</td><td>0.29%</td><td>41.40%</td><td>15.28</td></tr>
<tr><td>LakeraGuard</td><td>90.89%</td><td>53.19%</td><td>87.61%</td><td>77.23%</td><td>710.41</td></tr>
<tr><td>PIGuard</td><td>85.74%</td><td>77.39%</td><td>87.32%</td><td>83.48%</td><td>15.34</td></tr></table>
<h2>运行条件与解释边界</h2><p>{hardware}；无 GPU；单条顺序请求；TraceGuard 在调用线程执行，ONNX 配置 4 个 CPU 线程。
包含预处理/分词/推理，排除一次性加载与预热。系统执行次序未随机交替，结果为一次实测，不是生产容量或严格同核预算比较。</p>
<p>公开数据可能与既有开发、模型训练或评估重合；攻击含重复模板，NotInject 是专门构造的误报挑战集。
两者分数仅支持本批文本上的结论；不支持通用领先、未知攻击保证或全五项能力结论。
ProtectAI 是归档基线，不能代表所有当前新产品。PIGuard、Meta、Lakera 本次没有在本机运行。</p>
<p><a href="https://aclanthology.org/2025.acl-long.1468.pdf">ACL 2025 PIGuard Table 1</a> ·
<a href="https://github.com/uiuc-kang-lab/InjecAgent">InjecAgent</a> ·
<a href="https://huggingface.co/datasets/leolee99/NotInject">NotInject</a> ·
<a href="https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2">ProtectAI 模型卡</a></p>
</html>''', encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    render(args.report, args.out)
    print(json.dumps({"html": str(args.out), "png": str(args.out.with_suffix('.png'))}))
