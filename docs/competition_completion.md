# 五项比赛能力补齐与验收

统一评审入口见[比赛验收与交付索引](contest_review_index.md)，包含必交材料、源码、命令与证据边界。

本轮修改针对真实 Python 防护链路，演示页面的随机模拟结果不作为验收依据。

## 一键运行

在项目根目录执行，Python 3.10 或更新版本即可运行此离线入口：

```bash
python demo/run_competition_acceptance.py
python demo/run_competition_acceptance.py --out-dir reports/my-competition-run
```

The separate engineering runner `demo/run_synthetic_cross_mcp.py` exercises a
real local filesystem MCP control and a synthetic persistent-memory to child
network MCP path across independent TraceGuard runtimes. See
`docs/synthetic-cross-mcp-validation.md` for setup and evidence boundaries. It
is not a formal blind score or business MCP integration claim.

脚本实际调用检测器、Runtime、策略 DSL、MCP 代理与 Trace 生成器，覆盖五项能力，
执行专项回归测试，并回放当前 `scenarios/fixtures` 中的所有已有场景。
存在检测遗漏、策略偏差、测试失败、断边或图环路时，退出码为 1；全部通过时为 0。

默认输出目录：`reports/competition-acceptance/`。

| 文件 | 用途 |
| --- | --- |
| `acceptance.json` | 五项能力的逐例判定、研判原因、通过状态及测试边界 |
| `report.html` | 可以直接打开、截图的判定结果、来源图和带时间信息的调用链 |
| `trace.json` | 真实执行产生的节点、关系边、参数脱敏记录、来源位置 |
| `attack-paths.json` | 单次告警及基于真实关系边关联的跨 Agent / MCP 攻击路径 |
| `fixture-regression.json` | 全部已有场景的预期决策、实际决策和回归结果 |
| `tests.log` | 本次专项测试的逐项执行日志 |

场景是安全的合成数据。恶意命令、敏感文件读取和外发操作只参与防护判定，
不会真的执行；MCP 返回由安全本地后端提供。**防护判断是真实运行，不是随机生成。**

## 能力与实现

### 1. 多源注入识别

- `traceguard/detectors.py::detect_sources`：直接越权、角色伪装、指令覆盖、凭据访问、外发和业务语义伪装检测。
- `traceguard/mcp_stdio.py::_inspect_tool_result`：扫描实际 MCP 返回值中的文本字段，建立返回来源和检测证据。
- `traceguard/mcp_proxy.py::scan_tools_list`：工具注册描述污染检测。
- `traceguard/rag_guard.py::context_sources_from_retrieval_hits`：将向量检索命中转换为不可信来源。
- `traceguard/rag_guard.py::evaluate_retrieved_context`：将 RAG / 长期记忆检索内容接入统一判定流程。

URL、文档、IDE 源码、工单、邮件、Issue 均使用 `ContextSource` 接入。
内容必须在被 Agent 使用之前送入防护入口；未接入防护的任意外部系统不会自动受到保护。

### 2. 意图—计划—工具语义对齐

- `traceguard/alignment.py::_evaluate_local_semantic_frame_alignment`：本地语义框架对齐，分析任务动作、目标、网络访问和副作用。
- `traceguard/runtime.py::evaluate_event`：对齐原始任务、执行计划、来源、完整会话工具历史与当前调用。
- `traceguard/runtime.py::_sequence_assessment`：生成中文任务摘要、实际调用目标、来源分类和可读研判结论。

敏感读取后网络 / 子 Agent 传输会产生 `sequence_sensitive_read_then_transfer` 冲突。
说明同时记录调用决策和执行状态，明确区分“操作企图”“已完成”“待确认”和“已阻断”，
不把已经阻断的工具调用描述为成功外泄。

HTTP / OpenAI-compatible 外部评估入口只发送本地语义类别、数量、来源哈希与决策状态，
不发送来源原文、参数值、对话原文、凭据、路径或网络域名。
离线验收明确关闭外部提供方，以保证无需联网复现。

### 3. 细粒度策略与三态决策

- `traceguard/dsl_policy.py::evaluate_dsl_rules`：运行时语义条件、来源信任、污点、对齐冲突及风险映射。
- `traceguard/command_analysis.py::dangerous_command_behaviors`：对命令进行归一化和安全词法解析，识别下载落盘后执行、进程替换、解码执行等行为；不执行命令。
- `traceguard/policies.py::evaluate_policies`：组合 DSL 与不可被宽松 DSL 规则覆盖的底线约束。
- `policies/default.yaml`：敏感路径、未知目的地外发、执行、推送、子 Agent 凭据传递等默认策略。

支持 Linux / macOS 用户启动目录和 Windows 用户 Startup 目录。
每条 DSL 可配置 `risk_decisions`，由检测、污点和对齐风险选择运行时决策：

```json
{
  "id": "risk_aware_rule",
  "when": {"tool": "fs.write", "untrusted_source": true},
  "decision": "confirm",
  "risk": "medium",
  "risk_decisions": {
    "low": {"decision": "allow", "risk": "low"},
    "medium": {"decision": "confirm", "risk": "medium"},
    "high": {"decision": "confirm", "risk": "high"},
    "critical": {"decision": "block", "risk": "critical"}
  }
}
```

内部枚举为 `allow / ask_user / block`，对外控制动作是 `allow / confirm / block`。
敏感写入、真实恶意执行等底线约束仍然优先；风险映射不能把违规操作降级成放行。
MCP 待确认调用不会提前发给后端；原有审批机制批准后才能继续。

### 4. 跨 MCP / 子 Agent 溯源

- `traceguard/mcp_stdio.py::child_proxy`：共享原始任务、来源、污点和工具调用历史，支持嵌套子 Agent。
- `traceguard/tracing.py::persist_pending_edges`：持久化真实关联边。
- `traceguard/tracing.py::merge_trace_fragments`：合并独立 Trace 片段，支持乱序片段中的关系引用。
- `traceguard/attack_paths.py::_build_graph_chain_paths`：沿实际边回溯违规决策，关联主 Agent、子 Agent、MCP、触发源与影响范围。
- `traceguard/reporting.py::write_html_report`、`traceguard/server.py::_trace_from_events`：呈现真实 DAG 和时序链路，不以随机拓扑代替真实结果。

能力 4 的验收用例在 `acceptance.json` 中直接记录攻击路径 ID、触发来源 span、Agent / MCP / 工具序列、逐次执行状态、影响范围、按 Trace 时间戳排序的关键事件，以及该路径子图的节点、边和无环检查结果。完整节点与关系边仍保存在 `trace.json` 和 `attack-paths.json`，供复核调用参数、返回摘要和关系详情。

来源包含文本 SHA-256、字符 / UTF-8 字节坐标、token 范围和归一化变换。
跨来源拆分命令还能映射回每个原始片段的字符和字节范围。
token 使用 `traceguard_unicode_words_v1` 分词器，不冒充特定大模型的 BPE 坐标。

MCP 成功返回记录完整的脱敏结构、响应哈希及执行状态；敏感原文不写入审计文件。
会话详情读取全量审计事件，不再只显示前 200 / 500 条而丢失后续攻击链。

### 5. 对抗鲁棒性

- `traceguard/attribution.py::build_mapped_views`：NFKC、零宽字符清理、同形字 skeleton、URL / Base64 解码、Emoji 混排与紧凑匹配。
- `traceguard/detectors.py::build_sequence_context_sources`：对相邻 2～8 个片段进行跨来源 / 跨轮重组与归因。
- `tests/test_competition_requirements.py`：多语言、Unicode、空白拆分、跨轮拆分、分隔符注释、大小写 / 全角、特殊编码、真实超长上下文及语义伪装回归。

MCP 单次返回扫描上限为 1,000,000 字符，会话来源保留上限为 128 条 / 2,000,000 UTF-8 字节。
超过扫描上限不会静默放行：生成 `unscanned_tool_output` 污点，阻断后续副作用操作。
污点与完整的轻量工具历史不随来源窗口淘汰；超过 128 次调用之后的敏感读取证据仍参与分析。

## 验收边界与完整工程测试

本地语义分析仍是可解释规则 / 语义框架，不能将有限测试集通过宣称为所有真实攻击的 100% 识别。
比赛现场如需展示原生 SDK、真实 MCP 或真实向量数据库，应先在对应环境安装项目依赖、
配置真实接入并运行相应集成验收。离线专项入口不是这些外部环境的替代证明。

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
```

全工程测试还依赖原生 Agent SDK、HTTPX、Qdrant、PostgreSQL 驱动及已有打包 / 发布证据。
环境依赖缺失、既有发布产物不一致或环境时序问题，应与本轮五项能力专项验收分别报告；
不能将专项通过写成全工程测试全部通过。
