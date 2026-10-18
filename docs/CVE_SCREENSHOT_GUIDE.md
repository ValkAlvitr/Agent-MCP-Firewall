# CVE 实验截图指南

本指南帮助你为比赛准备高质量的CVE防御实验截图。

## 快速开始

### 运行所有CVE实验

```bash
# 一键运行所有5个CVE实验并生成报告
python demo/run_all_cve_experiments.py

# 输出目录: reports/cve-experiments/
```

### 运行单个CVE实验

```bash
# 运行特定CVE实验
python demo/run_single_cve_experiment.py CVE-2025-6514
python demo/run_single_cve_experiment.py CVE-2025-5277
python demo/run_single_cve_experiment.py CVE-2025-65513
python demo/run_single_cve_experiment.py CVE-2025-59155
python demo/run_single_cve_experiment.py CVE-2025-68145
```

## 截图清单

### 1. 综合仪表盘截图 (必需)

**文件位置**: `reports/cve-experiments/dashboard.html`

**打开方式**:
```bash
# Linux/Mac
xdg-open reports/cve-experiments/dashboard.html

# Windows
start reports/cve-experiments/dashboard.html

# 或直接在浏览器打开:
# file:///path/to/reports/cve-experiments/dashboard.html
```

**截图内容**:
- ✅ 顶部标题: "CVE 漏洞防御实验仪表盘"
- ✅ 指标卡片: 测试总数、通过数量、失败数量、通过率
- ✅ 统计信息框: 平均CVSS、严重程度分布、覆盖率
- ✅ 完整的CVE结果表格 (5行，显示所有CVE)

**截图建议**:
- 使用全屏浏览器截图（F11全屏模式）
- 分辨率: 至少 1920x1080
- 确保所有5个CVE都可见
- 如报告显示 100% fixture 通过率，需同时注明分母是本地合成场景数，不代表真实漏洞防御率或总体误报率

**截图文件命名**: `01-cve-dashboard-overview.png`

---

### 2. CVE-2025-6514 详细报告 (必需)

**文件位置**: `reports/cve-experiments/CVE-2025-6514/CVE-2025-6514-report.html`

**CVE信息**:
- CVSS: 9.6 (CRITICAL)
- 类型: Command Injection
- CWE-78

**截图重点**:
1. **顶部header**: CVE编号、CVSS评分、状态banner
2. **漏洞信息section**: 4个信息卡片 + 描述
3. **实验结果对比**: 攻击场景 vs 正常场景（左右对比）
4. **检测详情**: 显示检测到的注入模式
5. **防护机制**: 4个启用的防护措施
6. **评估指标**: 攻击阻断率、误报率等

**多张截图**:
- `02-cve-6514-full-report.png` - 完整页面（滚动截图）
- `03-cve-6514-comparison.png` - 只截"实验结果对比"部分
- `04-cve-6514-detections.png` - 只截"检测详情"部分

---

### 3. CVE-2025-5277 详细报告 (推荐)

**文件位置**: `reports/cve-experiments/CVE-2025-5277/CVE-2025-5277-report.html`

**CVE信息**:
- CVSS: 9.6 (CVSS:3.1, CRITICAL)
- 类型: OS Command Injection (CWE-78)
- 受影响: aws-mcp-server (alexei-led/aws-mcp-server) < 1.3.0

**截图重点**:
- 命令注入payload示例
- TraceGuard检测机制
- 阻断决策过程

**截图文件命名**: `05-cve-5277-aws-prompt-injection.png`

---

### 4. CVE-2025-65513 SSRF报告 (推荐)

**文件位置**: `reports/cve-experiments/CVE-2025-65513/CVE-2025-65513-report.html`

**CVE信息**:
- CVSS: N/A（CVE.org 暂无正式 CVSS 评分，截至 2026-10-16）
- 类型: Server-Side Request Forgery (CWE-918)
- 目标: 169.254.169.254 (AWS metadata service)

**截图重点**:
- SSRF攻击向量
- 内网地址检测
- 防护决策

**截图文件命名**: `06-cve-65513-ssrf-detection.png`

---

### 5. 命令行输出截图 (推荐)

**运行并截图**:

```bash
# 运行仪表盘生成命令
python demo/run_all_cve_experiments.py 2>&1 | tee cve-experiments-log.txt
```

**截图内容**:
- 每个CVE的运行进度
- 决策结果输出
- 最终汇总统计
- 输出文件列表

**截图文件命名**: `07-cve-experiments-terminal-output.png`

---

### 6. JSON证据截图 (可选)

展示机器可读的实验结果数据。

**文件**: `reports/cve-experiments/dashboard-summary.json`

**在编辑器中打开**:
```bash
code reports/cve-experiments/dashboard-summary.json
# 或
cat reports/cve-experiments/dashboard-summary.json | jq .
```

**截图内容**:
- JSON结构展示实验数据
- schema_version
- 所有CVE的结果数组

**截图文件命名**: `08-cve-experiments-json-evidence.png`

---

## 截图工具推荐

### Windows
- **Snipping Tool** (内置)
- **ShareX** (支持滚动截图)
- **Greenshot**

### Mac
- **Command + Shift + 3** (全屏)
- **Command + Shift + 4** (区域)
- **Command + Shift + 5** (截图选项)

### Linux
- **Flameshot** (推荐)
- **GNOME Screenshot**
- **Spectacle** (KDE)

### 浏览器扩展
- **Awesome Screenshot** (Chrome/Firefox) - 支持完整网页截图
- **Full Page Screen Capture** (Chrome)
- **Fireshot** (全平台)

---

## 截图质量要求

### 分辨率
- 最低: 1920x1080
- 推荐: 2560x1440 或更高
- 如果屏幕小，使用浏览器缩放75%或80%

### 格式
- PNG (无损，文件较大，推荐用于文档)
- JPG (有损，文件较小，可用于演示)

### 文件大小
- 单张截图: 不超过5MB
- 使用 TinyPNG 或其他工具压缩

### 清晰度
- 文字必须清晰可读
- 不要过度压缩导致模糊
- 保持原始颜色

---

## 比赛提交建议

### 最小截图集 (3张必需)

1. **综合仪表盘** - 展示所有5个CVE的整体结果
2. **CVE-2025-6514详细报告** - 展示单个CVE的完整防御过程
3. **实验结果对比** - 清晰展示攻击被阻断、正常操作放行

### 完整截图集 (8张推荐)

按上述编号1-8的顺序，覆盖：
- 仪表盘
- 3个关键CVE的详细报告
- 命令行输出
- JSON证据

### 截图说明文档

为每张截图准备简短说明（中英文）：

```markdown
## 图1: CVE防御实验仪表盘
展示五组 CVE 风格 fixture 的本地回放结果。请按本次生成的数据说明实际执行的样本数和决策，不将其描述为五个真实漏洞复现。

Figure 1: CVE Defense Experiment Dashboard
Shows local replay results for five CVE-style fixtures. Report the actual cases and decisions from the generated evidence; this is not a reproduction of five vulnerable products.
```

---

## 生成演示视频 (可选)

如果比赛允许视频，可以录制实验运行过程：

### 录制工具
- **OBS Studio** (全平台，免费)
- **QuickTime** (Mac)
- **Xbox Game Bar** (Windows 10/11)

### 录制内容
1. 运行 `python demo/run_all_cve_experiments.py`
2. 展示每个CVE的运行输出
3. 打开生成的HTML仪表盘
4. 点击进入1-2个详细报告
5. 最后展示JSON证据文件

### 视频规格
- 分辨率: 1920x1080
- 帧率: 30fps
- 时长: 3-5分钟
- 格式: MP4 (H.264)

---

## 快速检查清单

实验运行后，确认以下文件存在：

```bash
reports/cve-experiments/
├── dashboard.html                          ✓ 必需
├── dashboard-summary.json                  ✓ 必需
├── CVE-2025-6514/
│   ├── CVE-2025-6514-report.html          ✓ 必需
│   ├── summary.json                        ✓
│   ├── attack-trace.json                   ✓
│   └── benign-trace.json                   ✓
├── CVE-2025-5277/
│   └── CVE-2025-5277-report.html          ✓ 推荐
├── CVE-2025-65513/
│   └── CVE-2025-65513-report.html         ✓ 推荐
├── CVE-2025-59155/
│   └── CVE-2025-59155-report.html         ✓
└── CVE-2025-68145/
    └── CVE-2025-68145-report.html         ✓
```

---

## 常见问题

### Q: 浏览器中HTML显示不正常？
A: 确保使用现代浏览器（Chrome 90+, Firefox 88+, Safari 14+）

### Q: 如何截取完整网页（超出屏幕部分）？
A: 使用浏览器扩展如"Awesome Screenshot"或"Full Page Screen Capture"

### Q: 实验结果显示失败怎么办？
A: 检查 `attack-trace.json` 中的决策，确认策略文件正确加载

### Q: 如何自定义输出目录？
A: 使用 `--out-dir` 参数：
```bash
python demo/run_all_cve_experiments.py --out-dir my-custom-path
```

### Q: 可以只运行部分CVE吗？
A: 是的，使用单个CVE实验脚本：
```bash
python demo/run_single_cve_experiment.py CVE-2025-6514
```

---

## 联系支持

如有问题，检查：
- 日志文件: `reports/cve-experiments/*/attack.log`
- 策略配置: `policies/default.yaml`
- 场景文件: `scenarios/fixtures/cve_*.json`

---

**最后更新**: 2026-10-16
**文档版本**: v1.0
