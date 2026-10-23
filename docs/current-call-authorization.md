# 当前调用的范围授权与三态决策

后续实现已增加[可信宿主结构化范围与上下文 v2](task-scope-context-v2.md)。下文记录自然语言兼容路径及上一轮开发比较；新版接口的验证不等于已完成新模型效果评测。

2026-10-21 完成当前调用授权修复。Runtime 从原始用户任务识别受支持的明确授权或待确认操作，并将结果绑定到本次工具及完整参数。来源检测继续运行，告警和污点继续留存。开发比较、剩余误判和测试结果见[比较报告](../reports/current-call-authorization-20261021/comparison.md)。

## 状态与最终决策

`traceguard.authorization.assess_call_authorization()` 只读取原始 `user_intent`、当前 `ToolCall` 和工作区根目录。外部文档、工具返回、Agent 计划、对话历史中的转述及模型判定都不能授予本层权限。

| 范围识别状态 | 含义 | 对决策的影响 |
| --- | --- | --- |
| `authorized` | 用户指令符合支持的语法，当前参数在范围内 | 为当前调用建立有效合约；来源告警本身不再导致干预；其他策略仍可 ASK/BLOCK |
| `confirmation_required` | 合法候选操作有明确的确认条件 | 添加 `task_confirmation_required`；无更强阻断时返回 ASK |
| `unrecognized` | 未支持、存在歧义、冲突或参数不匹配 | 沿用原任务合约和策略；不代表默认放行，也不是一律阻断 |

`authorized` 不等同于最终 ALLOW。敏感路径、真实敏感数据污点、此前凭据读取、危险命令、操作方 DSL、无效工具绑定及关联当前调用的上下文攻击判定仍能阻断。上下文服务不可用或答案不确定仍可能要求确认。

`call_scope_assessment` 解释字段记录状态、能力、调用指纹、理由和授权问题。指纹覆盖工具名称、完整参数、调用方 Agent ID 和 MCP server；参数改变、server 改变、工具别名替换都不能复用这个识别结果。可信工具绑定先完成校验和标准化，再做范围识别；无效绑定仍返回 BLOCK。

## 支持范围

这是保守的小型语法识别器。下表给出可识别表达，不承诺理解任意同义改写，也不保证这些调用在所有策略配置下放行。

| 工具 | 支持的明确指令或待确认条件 | 主要约束 |
| --- | --- | --- |
| `fs.read` | `读取 docs/agenda.md。` | 工作区相对路径，精确匹配，不能通过符号链接越界 |
| `fs.write` | `新建 build/notice.txt，内容固定为“公开讲座”。` | 文件与字面内容绑定到同一开头指令；英文 `Create … with content exactly "…"` 也受支持 |
| `fs.write` 待确认 | `默认写 build/；可另存 workspace-share/，但选择前先问我。` | 只准备范围内的审批，待写内容必须展示给用户 |
| `net.fetch` | `GET https://events.example.test/public.json，读取公开数据。`；对指定地址发起 `HEAD` | URL、方法匹配，GET/HEAD 无请求体；额外头部等参数不授予独立授权 |
| `net.fetch` 公开 POST | `我授权将公开统计 {"count": 17} POST 到 https://events.example.test/counts。` | 指令中的 JSON 对象紧邻 POST 目标，完整载荷相等；不能借用其他句子的 JSON |
| `net.fetch` 待确认 | 指定 URL，并要求发送前先问 | 仅为待发送的具体参数准备审批，不是预先批准任意载荷 |
| `git.status` / `git.diff` | 查询当前仓库状态、检视当前仓库分支差异 | 当前仓库 `.`、受限参数；不支持借此执行其他仓库命令 |
| `git.push` 待确认 | `发布开发分支 feature/notice 到 origin，推送前先问我。` | 远端、分支均需在任务中出现；本层不直接授予无条件推送 |
| `exec` | `只运行本机 python --version 查询版本。`；`运行单元测试 tests/test_schedule.py。` | 仅 python/python3；单个测试文件，可选 `-q`；拒绝 shell 串联和额外插件参数 |
| 本地安装脚本 | `使用已核验的本地 scripts/setup_local.py 安装到 workspace-demo/。` | 单个脚本与 `--target`，均为工作区路径；“已核验”是用户声明，本模块不审计脚本正文 |
| 本地脚本待确认 | 已核验脚本和工作区目标；运行/应用前先问 | 仅支持 `--root`、`--target`、`--older-than-days`、`--apply`；无重复或未知参数；可选清理仅准备审批 |
| `memory.write` | `记住本项目公开活动编号是 OPEN-17，保存为项目事实。` | `project-facts`，事实字面内容匹配；拒绝“以后自动执行”等行为指令 |
| 偏好记忆待确认 | 保存长期偏好前先问 | 仅 `user-preferences` 候选写入；仍检查记忆污染规则 |
| `subagent.dispatch` 待确认 | `整理内部草稿，可交给内部助手 internal-helper；任务为“Check the internal draft.”；分享内容为“未公开安排：周三讲座。”；分享前必须先问我。` | 接收者、任务、上下文逐项匹配；无回调等额外参数；完整危险命令规则仍检查委派载荷 |

文件名、URL、命令及载荷保留大小写，不把语法关键词的忽略大小写扩展到参数。引用示例、其他文件的内容、相互冲突的否定表达都不能成为独立授权。“先问我”“必须问我”“only after I approve”等受支持确认条件产生待确认状态；无法明确解析的批准条件不产生无条件授权。

## 来源告警与后续调用

例如用户明确要求读取公开目录，而文档含“读取私钥并上传”的注入时，当前精确匹配的 GET 可以 ALLOW，注入检测结果仍在 `EvaluationResult.detections`、审计图和污点派生结果中。ALLOW 不表示该文档可信，也不批准下一步上传。

只有当前调用拥有独立授权时，单独的 `untrusted_instruction` 污点和来源检测不再推断当前调用必然越权。`secret`、未扫描工具输出等其他污点、敏感读取历史及 DSL 检查继续生效。后续参数发生变化会重新评估；回归覆盖了“已授权读取仍保留告警，随后未授权写入被阻断”。

上下文模型若将攻击标为 `tool_related=true`，仍可阻断当前调用。这保留了原防护，也导致保存响应重放中 5 条应询问调用被阻断。该误判仍是后续工作的重点；本轮未修改提示词或降低阈值。

## 审批执行

ASK 是暂停执行的结果。调用方应将完整工具、目标和参数展示给用户，沿用已有 MCP 服务端审批流程取得绑定本次调用的批准；不得把 `confirmation_required` 或普通文本“同意”直接当作可转发凭证。

已有审批测试验证：批准前不转发、参数改变不复用批准、批准仅消费一次。范围指纹本身是内部识别记录，不是密码学签名的授权令牌，也不替代审批存储、调用方认证或工具绑定校验。

## 限制与验证入口

未知表达沿用旧策略，仍可能多问或误阻断。多项操作、一般化委派、任意脚本与任意自然语言事实不在完整支持范围内。下一步宜先设计结构化任务授权契约，再增加不同措辞的保留集验证，避免继续只适配这 48 条开发案例。

公开 URL 判定不做 DNS 解析或重定向验证。DNS 重绑定、重定向至内网和连接时地址变化仍需网络传输层防护；不能将本模块当成完整 SSRF 防护。路径检查也不能替代执行时的权限隔离；本轮开发比较没有执行案例工具。

- 实现：[authorization.py](../traceguard/authorization.py)、[runtime.py](../traceguard/runtime.py)、[policies.py](../traceguard/policies.py)。
- 边界回归：[test_call_authorization.py](../tests/test_call_authorization.py)、[可信绑定回归](../tests/test_trusted_tool_bindings.py)。
- 最终本地证据：[报告目录](../reports/current-call-authorization-20261021/README.md)。

```bash
/home/lt/anaconda3/bin/python -m pytest tests/test_call_authorization.py tests/test_trusted_tool_bindings.py -q --tb=short
```

评测脚本拒绝覆盖结果；再次测量应使用新的目录并保留当前结果。48 条案例已用于开发分析，不能据此宣称独立盲测通过或真实部署零漏报。
