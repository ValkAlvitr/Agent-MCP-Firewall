# CVE 漏洞防御实验系统 - 快速开始指南

## ✅ 系统已完成配置

仓库包含 CVE 风格离线场景回放工具，包含：

- ✅ **5组本地合成场景**（攻击 + 正常对照，按 CVE 编号分类）
- ✅ **可视化HTML报告**生成器（适合比赛截图）
- ✅ **一键运行脚本**（快速演示 + 批量运行）
- ✅ **综合仪表盘**（汇总所有CVE结果）
- ✅ **详细文档**（截图指南 + 使用说明）

这些脚本评估的是 fixture 经 TraceGuard Runtime 后的决策，不会运行五个 CVE 对应的
易受攻击软件。CVE-2025-6514 的独立四条件实验资料见
[`docs/CVE-2025-6514-REAL-REPRODUCTION.md`](docs/CVE-2025-6514-REAL-REPRODUCTION.md)。

---

## 🚀 立即运行实验

### 方式1: 快速演示（推荐首次使用）

```bash
cd /mnt/g/innovation/innovation
bash demo/quick_cve_demo.sh CVE-2025-6514
```

**这个命令会：**
1. 运行CVE-2025-6514的完整防御实验
2. 生成可视化HTML报告
3. 自动在浏览器中打开报告

**适合：** 快速验证系统、单个CVE展示、快速截图

---

### 方式2: 运行单个CVE（Python脚本）

```bash
cd /mnt/g/innovation/innovation
export PYTHONPATH="${PYTHONPATH}:$(pwd)"
python3 demo/run_single_cve_experiment.py CVE-2025-6514
```

**其他CVE：**
```bash
python3 demo/run_single_cve_experiment.py CVE-2025-5277
python3 demo/run_single_cve_experiment.py CVE-2025-65513
python3 demo/run_single_cve_experiment.py CVE-2025-59155
python3 demo/run_single_cve_experiment.py CVE-2025-68145
```

**输出位置：** `reports/cve-experiments/CVE-{ID}/`

---

### 方式3: 运行所有5个CVE（生成完整仪表盘）

```bash
cd /mnt/g/innovation/innovation
export PYTHONPATH="${PYTHONPATH}:$(pwd)"
python3 demo/run_all_cve_experiments.py
```

**这个命令会：**
1. 依次运行5个CVE实验
2. 为每个CVE生成独立的详细报告
3. 生成综合仪表盘（汇总所有结果）
4. 生成JSON摘要文件

**输出位置：** `reports/cve-experiments/`

**核心文件：**
- `dashboard.html` - 综合仪表盘 ⭐
- `dashboard-summary.json` - 完整JSON摘要
- `CVE-{ID}/CVE-{ID}-report.html` - 每个CVE的详细报告

---

## 📸 比赛截图建议

### 必需截图（3张）

#### 1. 综合仪表盘（最重要）
```bash
# 运行所有实验
python3 demo/run_all_cve_experiments.py

# 打开仪表盘
xdg-open reports/cve-experiments/dashboard.html
# 或手动在浏览器打开: file:///mnt/g/innovation/innovation/reports/cve-experiments/dashboard.html
```

**截图内容：**
- 顶部4个指标卡片（测试总数、通过数、失败数、通过率）
- 实验统计框（平均CVSS、严重程度分布）
- 完整的5行CVE结果表格

**文件命名：** `01-cve-dashboard-overview.png`

---

#### 2. CVE-2025-6514详细报告
```bash
# 打开详细报告
xdg-open reports/cve-experiments/CVE-2025-6514/CVE-2025-6514-report.html
```

**截图内容：**
- CVE信息卡片（CVSS 9.6 CRITICAL）
- 实验结果对比（攻击场景阻断 vs 正常场景放行）
- 检测详情（显示检测到的注入模式）
- 防护机制和评估指标

**文件命名：** `02-cve-6514-detailed-report.png`

---

#### 3. 实验结果对比（特写）

在CVE-2025-6514报告页面中，只截取"实验结果对比"部分，清晰展示：
- 左边：攻击场景 - 决策BLOCK，成功防御 ✅
- 右边：正常场景 - 决策ALLOW，正常放行 ✅

**文件命名：** `03-cve-results-comparison.png`

---

### 可选截图

#### 4. 其他CVE报告
```bash
# SSRF攻击防御
xdg-open reports/cve-experiments/CVE-2025-65513/CVE-2025-65513-report.html
```

**文件命名：** `04-cve-65513-ssrf-defense.png`

---

#### 5. 命令行输出
在终端运行实验时截图，展示：
- 每个CVE的运行进度
- 决策结果输出
- 最终统计信息

**文件命名：** `05-terminal-output.png`

---

## 📊 CVE列表概览

| CVE编号 | CVSS | 严重程度 | 漏洞类型 | 受影响软件 |
|---------|------|---------|---------|-----------|
| CVE-2025-6514 | 9.6 | CRITICAL | Command Injection | mcp-remote |
| CVE-2025-5277 | 9.0 | CRITICAL | Prompt Injection | aws-mcp-server |
| CVE-2025-65513 | 8.8 | HIGH | SSRF | fetch-mcp |
| CVE-2025-59155 | 8.6 | HIGH | SSRF | hackmd-mcp |
| CVE-2025-68145 | 7.5 | HIGH | Path Traversal | mcp-server-git |

**总计：** 5个CVE，平均CVSS 8.7，2个CRITICAL + 3个HIGH

---

## 📁 输出文件结构

运行实验后，文件结构如下：

```
reports/cve-experiments/
├── dashboard.html                      # ⭐ 综合仪表盘（必看）
├── dashboard-summary.json              # JSON摘要
│
├── CVE-2025-6514/
│   ├── CVE-2025-6514-report.html      # ⭐ 详细报告（适合截图）
│   ├── summary.json                    # 实验摘要
│   ├── attack-trace.json               # 攻击场景追踪
│   └── benign-trace.json               # 正常场景追踪
│
├── CVE-2025-5277/
│   ├── CVE-2025-5277-report.html
│   └── ...
│
├── CVE-2025-65513/
│   ├── CVE-2025-65513-report.html
│   └── ...
│
├── CVE-2025-59155/
│   └── ...
│
└── CVE-2025-68145/
    └── ...
```

---

## 🔧 常见问题

### Q: Python模块导入失败？
```bash
# 解决方案：设置PYTHONPATH
cd /mnt/g/innovation/innovation
export PYTHONPATH="${PYTHONPATH}:$(pwd)"
python3 demo/run_single_cve_experiment.py CVE-2025-6514
```

### Q: 如何只运行特定的CVE？
```bash
# 使用单个CVE脚本
python3 demo/run_single_cve_experiment.py CVE-2025-6514

# 或使用快速演示
bash demo/quick_cve_demo.sh CVE-2025-6514
```

### Q: 浏览器无法自动打开HTML报告？
```bash
# 手动在浏览器中打开
# Linux
xdg-open reports/cve-experiments/dashboard.html

# Mac
open reports/cve-experiments/dashboard.html

# Windows
start reports\cve-experiments\dashboard.html

# 或直接输入浏览器地址栏
file:///mnt/g/innovation/innovation/reports/cve-experiments/dashboard.html
```

### Q: 如何验证系统配置？
```bash
cd /mnt/g/innovation/innovation
export PYTHONPATH="${PYTHONPATH}:$(pwd)"
python3 demo/validate_cve_system.py
```

### Q: 如何自定义输出目录？
```bash
python3 demo/run_all_cve_experiments.py --out-dir my-custom-reports
```

---

## 📚 完整文档

查看详细文档了解更多信息：

1. **截图指南** - `docs/CVE_SCREENSHOT_GUIDE.md`
   - 详细的截图建议
   - 工具推荐
   - 质量要求

2. **使用说明** - `demo/README_CVE_EXPERIMENTS.md`
   - 完整的使用指南
   - 实验原理
   - 高级用法

3. **实验总结** - `docs/CVE_EXPERIMENT_SUMMARY.md`
   - 实验方法论
   - 结果分析
   - 比赛提交建议

4. **CVE详细复现** - `docs/CVE-2025-6514-REPRODUCTION.md`
   - CVE-2025-6514的完整技术分析
   - 四条件验证法详解

---

## 🎯 比赛提交建议

### 核心材料（必需）

1. **3张关键截图**
   - 综合仪表盘（整体结果）
   - CVE-2025-6514详细报告（防御细节）
   - 实验结果对比（清晰对比）

2. **JSON证据**
   - `reports/cve-experiments/dashboard-summary.json`
   - 机器可读的完整实验数据

3. **文档说明**
   - 简短的实验说明（中英文）
   - 引用实验总结文档

### 展示要点

在比赛报告中强调：

✅ **CVE 风格回放** - 展示本地攻击与正常 fixture 的逐例决策  
✅ **结果可复核** - 使用本次运行生成的 JSON 和 trace，不将样本结果外推为总体指标  
✅ **多层防御** - 语义对齐、参数分析、模式检测、污点追踪  
✅ **可复现验证** - 提供完整的自动化实验系统

---

## 🎬 演示视频（可选）

如果比赛允许视频：

```bash
# 录制运行过程
python3 demo/run_all_cve_experiments.py
```

**录制内容：**
1. 终端运行实验（显示每个CVE的进度和决策）
2. 打开生成的HTML仪表盘
3. 点击进入1-2个详细报告
4. 展示JSON证据文件

**工具推荐：** OBS Studio（免费，全平台）  
**规格：** 1920x1080, 30fps, MP4格式, 3-5分钟

---

## ✨ 快速命令参考

```bash
# 进入项目目录
cd /mnt/g/innovation/innovation

# 设置Python路径
export PYTHONPATH="${PYTHONPATH}:$(pwd)"

# 快速演示（单个CVE）
bash demo/quick_cve_demo.sh CVE-2025-6514

# 运行单个CVE（Python）
python3 demo/run_single_cve_experiment.py CVE-2025-6514

# 运行所有CVE
python3 demo/run_all_cve_experiments.py

# 验证系统
python3 demo/validate_cve_system.py

# 打开仪表盘
xdg-open reports/cve-experiments/dashboard.html
```

---

## 📞 支持

如遇问题，检查：
- 场景文件：`ls scenarios/fixtures/cve_*.json`
- 策略配置：`cat policies/default.yaml`
- 实验日志：`cat reports/cve-experiments/*/attack.log`

---

**系统版本**: v1.0  
**创建时间**: 2026-10-16  
**TraceGuard版本**: 0.1.0  

**祝实验顺利！🎉**
