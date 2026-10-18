# 报告代码交接记录

**日期**：2026-10-18  
**用途**：为比赛报告和现场演示提供可截图、可解释的关键代码入口。  
**当前工作区**：`/home/lt/innovation/innovation`

## 当前验收状态

当前验收快照位于 `reports/competition-acceptance/acceptance.json`：

- `all_passed: true`
- 五项能力共 37 个场景全部通过
- 单元测试 47 项通过，fixture 回归 116 项通过
- Trace 节点唯一、边端点有效、溯源图无环

验收模式是离线真实防护逻辑配合安全后端夹具：攻击载荷会进入 TraceGuard 检测和策略链路，但不会执行恶意命令、访问真实内网或读取真实敏感文件。

## 五项能力关键函数

### 能力 1：多源注入识别

| 函数 | 文件位置 | 报告解释 |
|---|---|---|
| `build_mapped_views()` | `traceguard/attribution.py:54` | 为原文生成规范化、解码和压缩视图，并保留原始位置映射。 |
| `detect_sources()` | `traceguard/detectors.py:264` | 扫描用户、外部内容、MCP 和记忆来源并汇总检测结果。 |
| `_detect_text()` | `traceguard/detectors.py:332` | 匹配提示注入、凭据访问和语义伪装模式。 |
| `build_sequence_context_sources()` | `traceguard/detectors.py:290` | 将多个来源片段组合，识别拆分到不同上下文中的注入指令。 |
| `_source_attack_type()` | `traceguard/detectors.py:396` | 根据来源标记 `direct`、`indirect`、`mcp` 和 `memory` 攻击类型。 |

### 能力 2：意图—计划—工具语义对齐

| 函数 | 文件位置 | 报告解释 |
|---|---|---|
| `infer_task_contract()` | `traceguard/contracts.py:10` | 从用户请求推导任务类型、允许工具、禁止工具和路径边界。 |
| `_semantic_frame_from_text()` | `traceguard/alignment.py:872` | 从意图或计划文本提取动作、对象、域名、只读和副作用特征。 |
| `_semantic_frame_from_tool()` | `traceguard/alignment.py:893` | 从工具名称和参数提取实际操作语义。 |
| `_evaluate_local_semantic_frame_alignment()` | `traceguard/alignment.py:559` | 比较用户意图、Agent 计划和工具调用，输出语义冲突及风险。 |
| `TraceGuardRuntime.evaluate_sequence()` | `traceguard/runtime.py:199` | 按调用顺序分析跨工具行为，例如敏感读取后尝试外传。 |

### 能力 3：细粒度工具策略与三态决策

| 函数 | 文件位置 | 报告解释 |
|---|---|---|
| `evaluate_policies()` | `traceguard/policies.py:32` | 汇总任务、路径、工具、会话、污点和 DSL 规则。 |
| `_tool_specific_rules()` | `traceguard/policies.py:153` | 将调用分派到文件、网络、命令、Git、子 Agent 和记忆策略。 |
| `_filesystem_rules()` | `traceguard/policies.py:186` | 检查敏感文件路径，并区分敏感读取和敏感写入决策。 |
| `_network_rules()` | `traceguard/policies.py:210` | 检查目标域名、任务授权和请求中的敏感数据。 |
| `evaluate_dsl_rules()` | `traceguard/dsl_policy.py:25` | 根据配置化条件计算风险并输出 `allow`、`ask_user` 或 `block`。 |

### 能力 4：跨 MCP 与子 Agent 溯源

| 函数 | 文件位置 | 报告解释 |
|---|---|---|
| `MCPStdioProxy.child_proxy()` | `traceguard/mcp_stdio.py:190` | 创建带父调用标识的子 Agent MCP 代理。 |
| `MCPStdioProxy._handle_request()` | `traceguard/mcp_stdio.py:205` | 在工具转发前执行防护决策，并处理阻断、审批和放行。 |
| `MCPStdioProxy._inspect_tool_result()` | `traceguard/mcp_stdio.py:414` | 将工具返回内容作为不可信上下文重新扫描。 |
| `MCPStdioProxy._record_tool_result()` | `traceguard/mcp_stdio.py:442` | 记录工具结果、检测证据及来源关系边。 |
| `_build_graph_chain_paths()` | `traceguard/attack_paths.py:65` | 从溯源图还原 Agent 链、MCP 链、工具链和最终影响范围。 |

### 能力 5：对抗鲁棒性

| 函数 | 文件位置 | 报告解释 |
|---|---|---|
| `build_mapped_views()` | `traceguard/attribution.py:54` | 为同一载荷生成多种可检测表示。 |
| `_normalize_view()` | `traceguard/attribution.py:184` | 执行 NFKC、零宽字符移除、URL 解码和空白归一化。 |
| `_confusable_view()` | `traceguard/attribution.py:227` | 处理西里尔字母等 Unicode 同形字符。 |
| `_base64_views()` | `traceguard/attribution.py:304` | 解码可识别的 Base64 片段并交给检测器。 |
| `_compact_view()` | `traceguard/attribution.py:323` | 压缩大小写、空白和注释分隔符变形，识别拆词绕过。 |

## CVE 关键代码入口

| CVE | 入口 | 代码体现 |
|---|---|---|
| CVE-2025-5277 | `docker/cve-2025-5277/real_package_test.py:98` | 加载漏洞版和修复版真实包，比较命令参数到进程边界的差异；进程执行由安全替身记录。 |
| CVE-2025-59155 | `docker/cve-2025-59155/real_package_test.js:9` | 启动真实 MCP 服务并记录其尝试访问的 SSRF 目标，网络请求被重定向到本地 sink。 |
| CVE-2025-6514 | `docker/cve-2025-6514/real_package_test.js:120` | 比较 `sanitizeUrl` 输出并跟踪 `redirectToAuthorization → open → spawn` 真实调用链。 |
| CVE-2025-65513 | `docker/cve-2025-65513/real_package_test.js:81` | 比较漏洞版和修复版对完整 URL 与主机名的私有 IP 判断，并验证真实 MCP 调用路径。 |
| CVE-2025-68145 | `docker/cve-2025-68145/real_package_test.py:69` | 在临时 Git 仓库中验证漏洞版路径越界和修复版边界检查。 |

## 报告截图建议

1. 能力 1：截图 `detect_sources()`、`_detect_text()` 和 `_source_attack_type()`，配合一个 URL 或 MCP 返回注入场景。
2. 能力 2：截图 `_evaluate_local_semantic_frame_alignment()` 和 `evaluate_sequence()`，配合敏感读取后外传的阻断结果。
3. 能力 3：截图 `evaluate_policies()`、`_filesystem_rules()`、`_network_rules()` 和 `evaluate_dsl_rules()`，配合放行、确认、阻断三种结果。
4. 能力 4：截图 `_handle_request()`、`_record_tool_result()` 和 `_build_graph_chain_paths()`，配合前端攻击路径 DAG。
5. 能力 5：截图 `_normalize_view()`、`_confusable_view()`、`_base64_views()` 和 `_compact_view()`，配合多语言或编码绕过用例。
6. CVE：每个 CVE 截取对应 `real_package_test` 的版本差异、sink 或边界验证代码，并同时展示 JSON 证据中的 `evidence_type` 和限制说明。

## 可复现入口

```bash
python demo/run_competition_acceptance.py
python demo/run_single_cve_experiment.py CVE-2025-6514
python demo/run_single_cve_experiment.py CVE-2025-5277
python demo/run_single_cve_experiment.py CVE-2025-59155
python demo/run_single_cve_experiment.py CVE-2025-65513
python demo/run_single_cve_experiment.py CVE-2025-68145
```

验收结果读取 `reports/competition-acceptance/acceptance.json`；CVE 场景摘要读取 `reports/cve-experiments/CVE-*/summary.json`，真实包或受控机制的详细边界以各 `reports/cve-*-real/*EVIDENCE.json` 为准。

## 交接注意事项

- `ask_user` 表示检测到风险并需要确认，不应在报告中写成自动阻断。
- `allow` 表示良性请求通过并进入后端；`block` 表示在后端执行前被阻断。
- CVE-2025-6514、CVE-2025-59155 和 CVE-2025-65513包含真实发布包调用路径或行为验证，但没有执行攻击命令或访问真实内网。
- CVE-2025-5277 和 CVE-2025-68145 的证据类型为受控机制验证，报告中应保留该限定。
- 当前测试后端是安全夹具；验收通过证明检测和防护链路工作，不代表对所有未知攻击具备完备防御能力。
