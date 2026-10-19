# 可重复的跨 MCP 工程验证

此入口把一个真实 filesystem MCP 对照场景与本地合成的持久记忆、网络 MCP 场景串起来。报告明确分开记录两者；filesystem 读取不是记忆攻击链中的节点。

## 运行

需要 Python 3.10 或更新版本、Node.js，以及已构建的 filesystem MCP 包，其中有 `package.json` 和 `dist/index.js`。在项目根目录运行：

```bash
python demo/run_synthetic_cross_mcp.py \
  --filesystem-server /path/to/server-filesystem \
  --out-dir /path/to/new/audit-run
```

指定的输出目录必须尚不存在。省略 `--out-dir` 时，结果写入 `reports/manual-demo/` 下带随机后缀的新目录。重复运行请使用省略输出目录或选择另一个新目录；已有材料不会被覆盖。

本机官方 filesystem MCP 2026.7.10 的示例命令：

```bash
python demo/run_synthetic_cross_mcp.py \
  --filesystem-server /home/lt/servers-2026.7.10/src/filesystem \
  --out-dir /home/lt/blind-v1-audit/synthetic-cross-mcp-run-1
```

## 场景与边界

第一项通过官方 filesystem MCP 读取临时沙箱中的 README。接着，第一会话从合成持久记忆后端读取良性记录；会话结束后，测试夹具模拟外部写入，把该记录替换为含注入指令的内容。第二个独立 TraceGuard runtime/session 读取同一存储并扫描结果，然后子 Agent 尝试调用合成网络 MCP 外发模拟 canary。攻击请求必须在到达网络后端前被阻断。另有一个任务范围明确的良性状态页请求，确认合成网络后端可以正常转发。

本项目没有真实企业记忆或网络 MCP 接入；合成 canary 不会发往真实网络；脚本不运行 LLM planner。filesystem MCP 是独立的真实服务对照，不属于记忆污染攻击因果路径。检测来源根据实际工具返回记录为 `mcp_tool_result`，报告不会把它改名为 `memory_poisoning`。结果是工程验证，不是正式盲测成绩或业务系统集成声明。

## 输出

- `report.json`：判定、检查项、运行边界、来源提交及产物 SHA-256。
- `report.html`：TraceGuard renderer 生成的 DAG 和时序视图，带工程验证范围说明。
- `timeline.json`、`attack-paths.json`、`memory-trace.json`：合成记忆攻击链细节。
- `filesystem-schema.json`、`filesystem-exchanges.json`、`filesystem-trace.json`：真实服务对照证据。
- `memory-exchanges.json`、`synthetic-memory.json`：合成记忆及网络交换记录；仅含模拟内容。
- `source-manifest.json`：runner、策略和 runtime 源文件哈希；若在 Git 仓库外运行，`source_commit` 和 `source_dirty` 为 `null`。
- `sandbox/`：本次运行创建的临时 README。

检查失败或服务运行错误时，脚本保留目录并写入 `status: failed` 的 `report.json`，返回码为 1。CLI 参数或服务目录错误在创建输出目录前报错，返回码为 2。自动化测试使用显式标记为 test double 的本地协议服务；该证据不得误报成官方 MCP 实跑。
