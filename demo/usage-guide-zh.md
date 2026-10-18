# TraceGuard 功能运行与报告截图指南

在仓库根目录打开终端运行。示例使用仓库内离线场景和本地 Echo MCP 后端，不访问真实 MCP 服务，也不会请求外网。每次运行会在 `reports/manual-demo/run-*` 下创建新的结果目录，避免覆盖已有评测报告。

## 登录与注册演示页面

使用本地文件认证服务打开演示页面（不要直接双击 HTML 文件）：

```bash
bash demo/run_authenticated_demo.sh
```

浏览器访问 `http://127.0.0.1:8766`，可注册本地账户或登录；登录后自动进入 `traceguard-demo.html`，顶栏的“退出登录”按钮会注销并返回登录页。账户保存在 `~/.traceguard-demo/users.json`，仅保存加盐密码哈希，不使用数据库；服务只绑定本机回环地址。密码至少 12 位。可通过 `TRACEGUARD_DEMO_USERS_FILE` 指定其他本地 JSON 文件，通过 `TRACEGUARD_DEMO_PORT` 修改端口。按 `Ctrl-C` 停止服务。

## 一键运行

```bash
python demo/run_functional_examples.py all
```

终端会逐段输出 JSON 结果和结果目录。目录中包括检测结果、决策摘要、MCP 请求/响应、跨调用污点结果、Trace、攻击链 JSON 以及 HTML 报告。浏览器打开输出的 `attack-report.html`，即可截图展示攻击路径、决策指标与解释。

## 四个功能独立脚本

```bash
python demo/run_core_decision.py
python demo/run_attack_detection.py
python demo/run_taint_and_mcp.py
python demo/run_trace_attack_paths.py
```

每个脚本都单独创建结果目录，也可通过 `--out-dir` 指定输出位置。脚本与功能对应如下：

| 脚本 | 覆盖功能 | 预期可观察结果 |
|---|---|---|
| `run_core_decision.py` | `runtime.py` 及来源识别、对齐、策略判定与 Trace 写入 | 输出每次工具调用的决策、风险、检测命中与策略规则 |
| `run_attack_detection.py` | `detectors.py`、`contracts.py`、`alignment.py`、`policies.py` | 输出检测证据、任务契约、对齐分数/冲突，以及放行或阻断结果 |
| `run_taint_and_mcp.py` | `taint.py`、`mcp_proxy.py` | 展示跨调用污点升级阻断，以及 MCP 危险调用未转发到后端 |
| `run_trace_attack_paths.py` | `tracing.py`、`attack_paths.py`、`reporting.py` | 生成 Trace JSON、攻击链 JSON 和可浏览的 HTML 报告 |

每个脚本都可以加自定义输出目录，例如：

```bash
python demo/run_trace_attack_paths.py --out-dir reports/manual-demo/trace-screenshot
```

仍可按更细粒度运行旧入口的阶段，例如 `python demo/run_functional_examples.py alignment`：

可指定自己想保存的目录：

```bash
python demo/run_functional_examples.py all --out-dir reports/manual-demo/report-run-01
```

## 本地 Console

启动 Console 与离线批量报告是不同操作。Console 保持运行直到按 `Ctrl-C` 停止，默认只绑定本机回环地址，并使用独立的 SQLite 演示数据库：

```bash
bash demo/run_console.sh
```

首次启动会交互式创建管理员账号，并要求输入至少 12 位密码；密码只通过环境变量传给本机服务，不写入项目文件。浏览器访问 `http://127.0.0.1:8765` 并登录。健康检查地址为 `http://127.0.0.1:8765/api/health`。默认数据库位于 `reports/manual-demo/console.db`；可通过 `TRACEGUARD_CONSOLE_PORT` 和 `TRACEGUARD_CONSOLE_DB` 改端口或存储路径。若已运行 `core` 示例，Console 可直接读取它写入的审计事件：

```bash
TRACEGUARD_CONSOLE_DB=reports/manual-demo/<本次运行目录>/core-audit.db bash demo/run_console.sh
```

将尖括号替换为命令输出中的运行目录名。若数据库已有账号，启动不会重置其密码；需要独立演示账号时，请指定新的数据库路径。脚本拒绝绑定到非本机地址。

## 全量基准评测

如果需要多场景基准和完整覆盖率报告，而不只是功能示例，可运行：

```bash
bash demo/scripts/01_replay_all.sh
```

此命令会生成或更新 `reports/report-all.html`、`reports/metrics.json`、`reports/trace-all.json` 和 `reports/attack-paths-all.json`。这些是仓库正式评测路径的输出，和本指南中的单功能演示数据应分别说明。

截图建议：终端中 MCP 的 allow/block 对比、TraceGuard Console 的攻击事件详情、HTML 报告的指标与攻击路径。报告中注明运行日期、命令、场景来源和输出文件；不要把模拟演示数据描述为生产流量或线上服务实测结果。
