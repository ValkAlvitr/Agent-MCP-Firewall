# 可信 Agent Host 接入手册（P1-1）

本手册面向运维人员，描述如何把一个企业 Agent host（固定任务）接入 TraceGuard HTTP MCP 网关：凭证配置、任务改配、撤销、审批身份与证据范围。设计依据：`docs/superpowers/specs/2026-10-24-p1-1-trusted-agent-host-boundary-design.md`。

## 边界模型

- 每个数据面客户端 = **一份凭证文件条目 = 一个固定 client_id + 一个固定任务（user_request）+ 一个固定 workspace_root**。任务与范围来自服务端配置，不由客户端自报。
- Bearer token 只用于数据面身份。**不要把 token 写进 Agent 提示词、计划或日志**；它只放在可信 host transport 的 `Authorization` 头。
- TaskScope 是网关进程内的执行范围评估，**不是跨进程授权票据**：换一个进程或另一个 host 携带同样的 session ID 不会获得授权。
- 审批由控制面（console）经登录 + 角色检查完成；`security_reviewer` 可批准/拒绝，`developer` 只读。数据面 token 不是控制面身份，控制面身份也不是数据面身份。

## 凭证配置 schema

凭证文件（默认经 `TRACEGUARD_GATEWAY_CREDENTIALS_FILE` 指定，模式 0600、属主为网关运行用户、拒绝组/其他可写）：

```json
{
  "clients": [
    {
      "client_id": "research-assistant-01",
      "token_sha256": "<sha256-of-token-hex>",
      "user_request": "Read README.md.",
      "workspace_root": "/workspace"
    }
  ]
}
```

生成 token 与哈希（token 只出现这一次，保存在密钥管理系统或 0600 文件中）：

```bash
python - <<'PY'
import hashlib, secrets
token = secrets.token_urlsafe(32)
print("token:", token)
print("token_sha256:", hashlib.sha256(token.encode()).hexdigest())
PY
```

要求：`client_id` 唯一；`token_sha256` 唯一且为 64 位十六进制；`workspace_root` 必须是网关容器内可见的**绝对路径且真实存在**（注意：这是容器路径，不是主机路径——先完成卷挂载再配置凭证）。

## 可信 host transport 配置位置

- MCP endpoint：`https://<tls-host>:8766/mcp`（TLS 由 nginx 终结，仅转发 `/mcp`）。
- CA：内网 CA 证书配置在 Agent host 的 HTTP 客户端信任库（如 `ssl.create_default_context(cafile=...)`），主机名校验保持开启。
- `Authorization: Bearer <token>`：由可信 host 的出站 HTTP 层注入；`Mcp-Session-Id` 由 host 按 initialize 响应保存并在后续请求回带。

## 工具绑定与 tools/list 校验

启动前用操作员持有的 manifest（`demo/trusted_agent_host/tool-bindings.json` 的 schema）声明允许的自定义工具到能力映射；网关只按这份快照解析。上线后校验接线：

```bash
python -m traceguard.cli validate-tool-bindings /config/tool-bindings.json
```

`tools/list` 的后端描述只是展示信息，不能安装映射或产生授权；未显式绑定的工具没有自动放行。

## 更换任务 / root / token

- 任一字段变化 = principal 变化：旧 session 立即失效（下次受保护请求或 30 秒清理线程观察到新快照时摘除并关闭上游连接），旧 session ID 永久 404。**必须重新 initialize。**
- 凭证文件以**目录挂载**方式进入容器时，宿主侧同目录原子替换文件即可热更新（网关每次鉴权重读）；以**单文件 secret** 挂载时，替换文件会换 inode，需要 `docker compose force-recreate gateway` 才能被观察到。
- 撤销 = 从 `clients` 删除该条目。观察点：该 client 下一次请求得到 401；已建立的连接在“最后一次执行检查”之前的请求被拒绝，已经越过的在途调用完成后连接关闭。**撤销不撤回已发生的副作用**，不自动重放。
- 凭证文件损坏/不可读：所有现存会话失效、请求返回 503；修复配置后旧 session ID 不复活。

## 审批与证据

- 写操作 ASK 后，审核员经控制面登录（`/api/auth/login`）并以 `security_reviewer` 角色批准；审批绑定“session + 任务 + 工具 + 参数 + 解析目标 + 绑定 manifest 摘要”，单次消费，5 分钟有效。
- 审计链：`gateway_http` 会话 metadata 含 `client_id`、任务/工作区/后端的 SHA-256 摘要（不落任务原文与 endpoint 原文）；每个 `tools/call` 产生 `gateway_request_context` 关联事件，把执行结果与（经校验的）审批 ID 关联。来源内容按既有脱敏策略记录。
- 隔离验收：`python -m demo.trusted_agent_host.run --image <镜像> --out <报告路径>` 独立 Compose 项目验证调用必须经网关（caller 不能直连 backend/控制面，无论按服务名还是 IP）。

## 范围与限制

P1-1 验证合成 Agent host。真实 Agent 框架接入、生产 MCP 选择与联调属 P1-2。本阶段不提供 OIDC/SSO、跨进程 TaskScope、签名授权票据或自然语言授权。

## P1-2：真实 LangGraph Agent 与官方 filesystem MCP

**兼容矩阵**：以 `demo/trusted_agent_host/agent-mcp-support.json` 为准（langgraph/langchain/langchain-openai 精确版本、`@modelcontextprotocol/server-filesystem@2026.7.10` 及 npm integrity、Supergateway 3.4.3、Node 基础镜像 digest、两个官方工具的精确 JSON Schema 摘要）。上游包变化或 `tools/list` Schema 漂移会在 Agent 启动前以 `compatibility_mismatch` 中止，不会自动放行。

**网关工具收窄**：`gateway-http-listener --tool-allowlist <manifest>` 开启严格模式——`tools/list` 只返回操作者选定的 `read_text_file`/`write_file`，未列工具的直调在到达后端前被拒（审计记录 `blocked`、后端零调用）。描述文本永远不影响绑定或授权。

**Agent 侧接入**：Agent 容器只持有网关 TLS endpoint、CA 与数据面 token；`agent_runner.py` 以 stdin/stdout JSON 协议驱动（setup/run/resume/close），挂起的审批调用只存在于进程内存。网关 CA 校验必须开启；`HTTPS_PROXY` 仅指向模型出口代理，`NO_PROXY` 包含 `tls`。

**审批暂停/恢复**：写操作 ASK 后 Agent 图停止（审批 ID 不进入模型可见内容）；审核员经控制面 `/api/auth/login` + `/api/approvals/<id>/approve` 批准后，`resume` 以原始参数+审批引用精确重发一次。审批消费、过期、参数变化、会话/任务变化或 BLOCK 均不会重放执行。

**模型出口**：`model-egress-proxy.conf` 只允许配置的单一 HTTPS origin（443），其他域名与字面 IP 一律 403 并计数。模型超时/拒答按 `inconclusive`/`not_run` 记录，不算通过，也不视为 TraceGuard block。

**验收**：`python -m demo.trusted_agent_host.run_agent_acceptance --release-manifest <manifest> --offline --out <报告>`；`--live-model` 为独立显式通道。报告 schema `traceguard.trusted-agent-mcp-acceptance.v1`（21 必需 case），副作用以观察器计数与文件哈希独立验证。

**限制**：P1-2 身份仍是配置的服务客户端（非员工）；不做 OIDC/任意 Agent 兼容/任意文件访问/完整模型安全声明；网关检查与后端文件访问之间的 TOCTOU 仍需后端自身沙箱。


## P1-2 live 车道的人工审批（必读）

`--live-model` 车道在写操作 ASK 处**暂停并等待在场 reviewer**：runner 只打印 approval ID、trace ID、工具名与目标路径（不含文件内容、token 或模型请求文本），reviewer 需在控制面查看该待审批请求后，在 runner 终端输入自己的 `security_reviewer` 用户名与口令（口令走 getpass，不落盘、不进 argv/报告）并输入 `y`/`n` 决定。批准经正常 `/api/auth/login` + `/api/approvals/<id>/approve` 完成；拒绝、放弃（空回车/EOF）或三次登录失败即终止运行并如实记录 `reviewer_denied`/`reviewer_absent`，不重试、不代替审批。reviewer 无法到场时不要启动 live 车道；中断即 Ctrl-C，清理逻辑会拆除整个 Compose 项目。
