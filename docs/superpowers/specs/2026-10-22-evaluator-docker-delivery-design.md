# 评委 Docker 演示包设计

## 目标

交付一个位于 `/home/lt/traceguard-docker` 的独立目录，评委能够从本机直接加载镜像、启动 TraceGuard 网页演示和演示 MCP，并运行离线验收。真实 API key 不写入源码副本、镜像层、Compose 配置、示例环境文件或 README。

## 构建来源与交付内容

以 `/home/lt/traceguard` 中已整理的提交副本为来源。该副本中的核心运行时、网页演示、MCP mock 和验收脚本与当前工作区对应文件一致；不会将当前 2.3 GB 的开发工作树整体送入镜像。Docker 构建上下文排除 `.env*`、运行时数据库、缓存、字节码、版本控制与开发助手材料。交付目录包含完整的筛选后项目副本、Dockerfile、Compose 配置、中文 README、文件清单及 `docker save` 镜像归档，既可直接加载运行，也可从源码重建。

## 运行结构

- `demo` 服务运行 `demo/auth_server.py`，使用 `/var/lib/traceguard-demo` 持久化评委注册的账户及本地演示事件。
- `mcp` 服务运行 `demo/mock_streamable_http_mcp_server.py`，只提供 dry-run 工具，不访问外部服务。
- 两个服务使用同一个非 root Python 镜像。Compose 默认仅将网页 `8766` 和 MCP `8898` 发布到宿主机回环地址。
- 网页演示默认使用本地规则和固定样例，不需要 API key。模型驱动的 `demo/run_attack_stream.py` 属于可选实验；若用户自行提供凭据，应仅以运行时环境变量注入，绝不写入交付物。
- 认证服务保持默认拒绝非回环绑定；容器仅在显式设置 `TRACEGUARD_DEMO_ALLOW_NON_LOOPBACK=1` 时允许绑定容器网卡。宿主机端口仍绑定回环地址。

## 评委流程

1. `docker load -i traceguard-evaluator.tar`。
2. `docker compose up -d` 并打开 `http://127.0.0.1:8766`，通过注册页创建本地演示账户。
3. 通过 `http://127.0.0.1:8898/mcp/github` 查看 Streamable HTTP MCP mock；调用只返回 dry-run 结果。
4. 运行 Compose 的一次性 `evaluator` 服务，执行 `demo/run_competition_acceptance.py`，将 HTML/JSON 验收结果写入交付目录的 `results/`。
5. 使用 `docker compose down` 停止服务；账户和演示数据保留在命名卷中。

## 失败处理与边界

Compose 健康检查用于确认服务启动；离线验收失败时返回非零状态并保留报告。API key 缺失不会阻止网页、mock MCP 或离线验收；联网模型比较不属于默认离线流程。所有危险工具均为 mock/no-op，交付包不执行真实恶意命令、外传数据或访问敏感文件。镜像和演示仅面向本机评审，不作为公网部署方案。

## 验证

- 认证服务回归测试覆盖默认回环限制及显式容器绑定开关。
- 构建镜像后运行 Compose 健康检查，验证登录页可访问及账户注册可用。
- 从宿主机调用 mock MCP 的 `initialize`、`tools/list` 与 dry-run `tools/call`。
- 在容器中运行离线五项能力验收，确认脚本报告状态与退出码一致，输出文件落入挂载目录。
- 检查构建上下文、镜像环境和交付归档不含真实凭据、运行数据库或开发助手配置。
