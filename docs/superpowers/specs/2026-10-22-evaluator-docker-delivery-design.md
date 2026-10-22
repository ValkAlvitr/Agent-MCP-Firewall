# 评委 Docker 演示包设计

## 目标

交付一个位于 `/home/lt/traceguard-docker` 的独立目录，评委能够从本机直接加载镜像、启动 TraceGuard 网页演示和演示 MCP、自动看到持续攻击流与随机 CVE 场景，并运行离线验收。真实 API key 不写入源码副本、镜像层、Compose 配置、示例环境文件或 README。

## 构建来源与交付内容

以 `/home/lt/traceguard` 中已整理的提交副本为来源。该副本中的核心运行时、网页演示、MCP mock 和验收脚本与当前工作区对应文件一致；不会将当前 2.3 GB 的开发工作树整体送入镜像。Docker 构建上下文排除 `.env*`、运行时数据库、缓存、字节码、版本控制与开发助手材料。交付目录包含完整的筛选后项目副本、Dockerfile、Compose 配置、中文 README、文件清单及 `docker save` 镜像归档，既可直接加载运行，也可从源码重建。

## 运行结构

- `demo` 服务运行 `demo/auth_server.py`，使用 `/var/lib/traceguard-demo` 持久化评委注册的账户及本地演示事件。
- `attack-stream` 服务以 `python demo/run_attack_stream.py --mode simulated --rounds 0 --interval 5` 自动运行。模拟基线与受保护调用都使用隔离临时目录及合成 canary，TraceGuard 决策写入共享 `data/traceguard.db`；网页每秒读取一次并展示结果。
- `mcp` 服务运行 `demo/mock_streamable_http_mcp_server.py`，只提供 dry-run 工具，不访问外部服务。
- 三个服务使用同一个非 root Python 镜像。Compose 默认仅将网页 `8766` 和 MCP `8898` 发布到宿主机回环地址。
- 登录后，网页立即运行一次随机 CVE 固定场景，此后每 10 秒随机运行一个场景；通过现有认证 CVE API 评估并向当前登录账户事件流写入 trace。攻击数据来自合成 fixture，危险工具不会实际执行；页面未登录时不运行 CVE 场景。
- 默认攻击流和 CVE 展示使用本地规则及合成输入，不需要 API key。模型驱动的攻击运行属于可选实验；若用户自行提供凭据，应仅以运行时环境变量注入，绝不写入交付物。
- 认证服务保持默认拒绝非回环绑定；容器仅在显式设置 `TRACEGUARD_DEMO_ALLOW_NON_LOOPBACK=1` 时允许绑定容器网卡。宿主机端口仍绑定回环地址。

## 评委流程

1. `docker load -i traceguard-evaluator.tar`。
2. `docker compose up -d` 并打开 `http://127.0.0.1:8766`，通过注册页创建本地演示账户。攻击流已自动启动；登录后网页会显示攻击流和每 10 秒产生的随机 CVE 事件。
3. 通过 `http://127.0.0.1:8898/mcp/github` 查看 Streamable HTTP MCP mock；调用只返回 dry-run 结果。
4. 运行 Compose 的一次性 `evaluator` 服务，执行 `demo/run_competition_acceptance.py`，将 HTML/JSON 验收结果写入交付目录的 `results/`。
5. 使用 `docker compose down` 停止服务；账户、事件和攻击流数据库保留在命名卷中。

## 失败处理与边界

Compose 健康检查用于确认服务启动；离线验收失败时返回非零状态并保留报告。API key 缺失不会阻止网页、攻击流、随机 CVE、mock MCP 或离线验收；联网模型比较不属于默认离线流程。攻击流是本地受控模拟，不代表真实模型生成行为；CVE 项目运行的是固定合成场景，不是重新利用真实受影响服务。所有危险工具均为 mock/no-op，交付包不执行真实恶意命令、外传数据或访问敏感文件。镜像和演示仅面向本机评审，不作为公网部署方案。

## 验证

- 认证服务回归测试覆盖默认回环限制及显式容器绑定开关。
- 构建镜像后运行 Compose 健康检查，验证登录页可访问及账户注册可用。
- 确认攻击流在无 API key 时每约 5 秒写入共享数据库，登录后的网页轮询能展示最新结果。
- 确认登录后 CVE 首次运行及后续约 10 秒间隔的随机运行会生成事件与 trace，未登录时不会触发。
- 从宿主机调用 mock MCP 的 `initialize`、`tools/list` 与 dry-run `tools/call`。
- 在容器中运行离线五项能力验收，确认脚本报告状态与退出码一致，输出文件落入挂载目录。
- 检查构建上下文、镜像环境和交付归档不含真实凭据、运行数据库或开发助手配置。
