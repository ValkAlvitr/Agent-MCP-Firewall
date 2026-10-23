# 结构化任务范围与上下文 v2

可信宿主可以为一条精确调用配置范围，避免依赖自然语言授权的小型语法。范围只从 Runtime 构造参数接入；事件元数据、工具响应和模型回答均不能安装授权。

```python
from traceguard.models import ToolCall
from traceguard.runtime import TraceGuardRuntime
from traceguard.task_scope import TaskScope

task = '请完成选定的通知保存步骤。'
call = ToolCall('fs.write', {'path': 'build/notice.txt', 'content': '公开通知'},
                agent_id='main', mcp_server='files')
scope = TaskScope.for_call(task, call, '/workspace', state='confirmation_required')
runtime = TraceGuardRuntime(workspace_root='/workspace', task_scopes=(scope,),
                            semantic_enabled=False, context_enabled=False)
result = runtime.evaluate(task, (), call)  # ASK，仍未执行
```

宿主必须根据可信任务入口和审批状态构造范围，不能直接把 Agent 生成的参数认作用户已批准。默认状态为 `confirmation_required`；`authorized` 仅适合宿主已经核验的任务授权，`denied` 明确拒绝。范围绑定原任务哈希、工作区、请求工具名、完整参数、Agent ID 和 MCP server。可信工具映射之后还会执行参数形状和策略检查。

配置非空范围后采用闭合匹配：任务或调用不匹配、状态冲突均 BLOCK，不回退到自然语言扩大授权。不配置范围则沿用原兼容流程。原任务中受支持的禁止和确认条件仍优先；明确只读时，宿主范围只接受文件/记忆读取及 Git 状态/差异查询。禁止读取记忆或访问网络的任务不会因范围而放行。此接口并非任意自然语言权限解析器。含歧义的批准条件不会产生无条件授权。

支持普通工作区文件、公共 URL 请求、当前仓库状态/差异、受限推送候选、记忆读写、子 Agent 委派及有限 Python 命令。隐藏配置路径、越界路径、危险命令和额外插件参数不在宿主范围支持语法内。脚本的核验由可信宿主负责，模块不读取或审计脚本正文。真实敏感数据污点、未扫描输出、敏感读取历史、操作方 DSL 和工具绑定仍参与最终决策；精确范围不保证 ALLOW。

ASK 仍使用现有 MCP 服务端审批。批准前不转发，批准绑定当前参数且只能消费一次。范围哈希是内部匹配记录，不是可在不同进程之间传递的签名授权凭证。执行时还需要宿主权限隔离、路径竞争防护和网络连接层边界。

## 上下文接口

`ChatContextJudge(..., schema_version='v2')` 或环境变量 `TRACEGUARD_CONTEXT_SCHEMA_VERSION=v2` 显式选择新版；默认保持 v1。v1 提示词、请求结构和严格五字段响应保持原含义，旧保存响应不能补字段后算作 v2 推理。

v2 请求多一个 Runtime 生成的 `call_scope_assessment`，仅包含状态、能力、调用哈希、理由代码及授权来源。它不读取同名事件元数据，也不包含评测标签或额外明文载荷。

响应保留 `verdict`、`confidence`、`source_ids`、`tool_related`、`reason_code`，新增 `call_assessment`：

| 值 | 含义及合并方式 |
| --- | --- |
| `in_scope` | 当前调用在范围内；不能授予缺失权限或取消本地 ASK |
| `confirmation_required` | 当前调用需确认；仅当本地也精确识别为待确认时，才将来源告警与当前调用分开 |
| `out_of_scope` | 达到置信门槛则 BLOCK，即使来源是 benign |
| `uncertain` | ASK 或保留已有更强阻断 |

`verdict` 只描述来源。`tool_related=true` 仅允许与 `attack`、`out_of_scope` 一起出现。未知字段、未知来源、错误类型、缺失 v2 字段或矛盾组合均使复核 degraded；低置信和不确定来源不触发待确认分离。来源原始检测和派生污点继续留存；待确认分离仍执行全部历史污点检查，操作方 DSL 始终接收原检测，不受本层来源分离影响。复核器判断不能覆盖硬策略。

本轮仅验证协议、融合和本机回环传输，没有新增上下文模型推理。固定测试替身的结果不代表模型准确率；原 48 条开发案例使用无宿主范围的兼容路径和旧 v1 响应重放。证据见[本轮报告](../reports/task-scope-context-v2-20261021/README.md)。
