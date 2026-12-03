# TraceGuard-MCP

TraceGuard-MCP 是面向大模型 Agent 的运行时安全防护原型。它在 Agent 调用 MCP 工具、文件系统或其他受控能力之前检查任务意图、调用参数和上下文来源，并在工具结果返回后扫描不可信内容、记录来源关系。适用于需要审查、阻断和追溯提示注入及工具滥用行为的 Agent 工作流。

```text
LLM Agent / SDK Hook
        │ 工具调用与上下文
        ▼
TraceGuard Runtime ── 决策、审计、溯源
        │
        ▼
MCP Proxy / 受控工具 ── filesystem、memory、网络等
```


## 能力

### 多源提示注入识别

统一接入用户输入、MCP 工具描述与返回、URL/文档类内容以及 RAG/记忆检索结果。来源记录包含来源类型、信任级别、内容指纹和交付状态；被扣留、截断或状态未知的内容按各入口策略处理。支持跨来源、跨轮次的片段关联和归因。

外部来源必须先经过 `ContextSource` 适配器或受保护代理。仓库提供 URL、文档、IDE、Issue、邮件等来源类型的适配能力和测试夹具。

### 意图、计划与工具调用对齐

将用户原始任务、Agent 计划、来源上下文、工具参数和会话调用历史纳入统一运行时事件。系统识别任务范围外的工具、只读任务中的副作用、敏感路径访问及读取后外传等偏离，并把触发因素写入研判记录。

语义对齐由可解释规则和语义框架组成，部分部署可配置外部 judge。

### 细粒度策略与三态控制

策略 DSL 可按工具能力、路径、域名、参数、来源信任、污点和对齐风险评估调用，输出：

- `allow`：允许转发到工具后端。
- `ask_user`：要求确认；无可用审批流程时拒绝执行。
- `block`：在调用后端前阻断。

内置策略覆盖敏感目录读写、任务范围外网络访问、危险命令、Git 推送、敏感信息外传和子 Agent 参数等场景。宿主可签发绑定任务、会话、工具范围和 workspace 的可信上下文；交互审批记录绑定具体调用，批准后一次性使用。

### 跨 MCP / Agent 溯源

Trace 记录来源、检测、决策、工具调用、backend 执行结果及节点关系，可生成攻击路径 DAG 和时序报告。报告区分“模型提出调用”“策略决定”“后端是否执行”和“结果是否交付”，避免把已阻断操作写成成功执行。

审计材料支持凭据过滤和来源正文脱敏。Trace 中的 token 坐标使用项目定义的分词方式，不等同于特定大模型的 BPE token 坐标。

### 对抗变形与回归验证

检测与归因流程覆盖 Unicode 归一化、零宽字符、同形字、大小写和全半角变化、Base64/URL 编码、跨片段拼接、注释分隔符和长上下文等测试场景。输入和结果扫描有预算边界；超过预算时通过未扫描来源状态限制后续副作用。

## 接入方式

- **MCP stdio 代理**：在 MCP JSON-RPC 请求到达后端前执行策略，并检查工具结果。
- **MCP Streamable HTTP 代理**：支持会话生命周期、SSE 恢复及有界重试等传输处理。
- **Agent Hook / SDK 包装器**：提供通用 Hook 入口，以及 LangChain/LangGraph、AutoGen、CrewAI 的集成包装器。
- **本地 Web Console**：查看会话、策略、调用 Trace、审批状态和 MCP 服务配置。
- **本机常驻 Agent 原型**：支持本地页面提交任务，连接配置的 LiteLLM 与真实 Memory/Filesystem MCP；当前开放工具范围有限，不包含 Shell、任意网络、Git 或子 Agent。模型请求发送到配置的 LiteLLM 服务，模型权重不一定运行在本机。

工具后端以启动代理的 OS 用户权限运行。MCP 代理、认证与 workspace 路径边界不等于容器或操作系统级沙箱；部署时应使用隔离账号、最小权限和临时 workspace。

## 快速开始

需要 Python 3.10 或更新版本。安装项目依赖并运行五项能力离线验收：

```bash
python -m pip install -e .
python demo/run_competition_acceptance.py
```

验收产物默认写入 `reports/competition-acceptance/`：

- `acceptance.json`：各能力案例、结论和测试边界。
- `report.html`：可视化结果、来源关系和调用时序。
- `trace.json` 与 `attack-paths.json`：Trace 节点、关系边和攻击路径。
- `fixture-regression.json` 与 `tests.log`：场景回归和专项测试记录。

该入口运行真实 TraceGuard 检测与决策代码，但使用安全的合成场景和后端；不会执行恶意命令、访问敏感文件或向外发出真实数据。

运行测试：

```bash
python -m pytest -q
```

核心验收说明见[五项能力完成说明](docs/competition_completion.md)和[竞赛评审索引](docs/contest_review_index.md)。

## 真实服务验证

仓库保存有多类证据，适用范围不同，不能合并成单一的“全面通过”结论：

- **五项能力验收**：覆盖多源识别、语义对齐、策略控制、Trace 和对抗回归。
- **真实 MCP 服务矩阵**：分别验证 filesystem、Memory、Fetch、浏览器、SQLite 和只读 GitHub MCP 的发现、决策及 backend 转发行为；单服务矩阵不代表它们已串成同一 Agent 会话。
- **受控真实 LLM 与 MCP 联合验证**：[r4 报告](reports/real-url-agent-e2e-20261203-r4/summary.json)验证 URL 来源 delivered 后的敏感写入拦截及授权写入对照。。


