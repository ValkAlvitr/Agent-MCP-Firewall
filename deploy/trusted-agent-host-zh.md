# 可信 Agent Host 接入手册（P1-1）

本手册面向运维人员，描述如何把一个企业 Agent host（固定任务）接入 TraceGuard HTTP MCP 网关：凭证配置、任务改配、撤销、审批身份与证据范围。设计依据：`docs/superpowers/specs/2026-10-24-p1-1-trusted-agent-host-boundary-design.md`。

## 边界模型

- 每个数据面客户端 = **一份凭证文件条目 = 一个固定 client_id + 一个固定任务（user_request）+ 一个固定 workspace_root**。任务与范围来自服务端配置，不由客户端自报。
- Bearer token 只用于数据面身份。**不要把 token 写进 Agent 提示词、计划或日志**；它只放在可信 host transport 的 `Authorization` 头。
- TaskScope 是网关进程内的执行范围评估，**不是跨进程授权票据**：换一个进程或另一个 host 携带同样的 session ID 不会获得授权。
- 控制面审核接口与数据面调用分离；数据面 token 不是控制面身份，控制面身份也不是数据面身份。当前 ASK 执法策略为默认拒绝，不等待 reviewer。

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

- ASK 与 BLOCK 都拒绝执行，但审计中保留原始分类：ASK=`decision_code: 2`、BLOCK=`decision_code: 1`，二者 `enforcement_action: block`。新 ASK 调用不创建审批、不产生可恢复的 approval ID。
- 审计链：`gateway_http` 会话 metadata 含 `client_id`、任务/工作区/后端的 SHA-256 摘要（不落任务原文与 endpoint 原文）；每个 `tools/call` 产生 `gateway_request_context` 关联事件，并记录策略分类和执法结果。来源内容按既有脱敏策略记录。
- 隔离验收：`python -m demo.trusted_agent_host.run --image <镜像> --out <报告路径>` 独立 Compose 项目验证调用必须经网关（caller 不能直连 backend/控制面，无论按服务名还是 IP）。

## 范围与限制

P1-1 验证合成 Agent host。真实 Agent 框架接入、生产 MCP 选择与联调属 P1-2。本阶段不提供 OIDC/SSO、跨进程 TaskScope、签名授权票据或自然语言授权。

## P1-2：真实 LangGraph Agent 与官方 filesystem MCP

**兼容矩阵**：以 `demo/trusted_agent_host/agent-mcp-support.json` 为准（langgraph/langchain/langchain-openai 精确版本、`@modelcontextprotocol/server-filesystem@2026.7.10` 及 npm integrity、Supergateway 3.4.3、Node 基础镜像 digest、两个官方工具的精确 JSON Schema 摘要）。上游包变化或 `tools/list` Schema 漂移会在 Agent 启动前以 `compatibility_mismatch` 中止，不会自动放行。

**网关工具收窄**：`gateway-http-listener --tool-allowlist <manifest>` 开启严格模式——`tools/list` 只返回操作者选定的 `read_text_file`/`write_file`，未列工具的直调在到达后端前被拒（审计记录 `blocked`、后端零调用）。描述文本永远不影响绑定或授权。

**Agent 侧接入**：Agent 容器只持有网关 TLS endpoint、CA 与数据面 token；`agent_runner.py` 以 stdin/stdout JSON 协议驱动（setup/run/model_accounting/close）。网关 CA 校验必须开启；`HTTPS_PROXY` 仅指向模型出口代理，`NO_PROXY` 包含 `tls`。

**ASK 执法**：Agent 保留 `ask_user` 分类及数值码 `2`，但将它作为 `block` 执行。工具调用向 Agent 返回有限拒绝结果；不创建审批、不登录 reviewer、不暂停、不恢复或重发。ALLOW 才转发后端；BLOCK 使用数值码 `1` 并同样拒绝。

**模型出口**：`model-egress-proxy.conf` 只允许配置的单一 HTTPS origin（443），其他域名与字面 IP 一律 403 并计数。模型超时/拒答按 `inconclusive`/`not_run` 记录，不算通过，也不视为 TraceGuard block。

**验收**：`python -m demo.trusted_agent_host.run_agent_acceptance --release-manifest <manifest> --offline --out <报告>`；`--live-model` 为独立显式通道。报告 schema `traceguard.trusted-agent-mcp-acceptance.v1`（21 必需 case），副作用以观察器计数与文件哈希独立验证。

**限制**：P1-2 身份仍是配置的服务客户端（非员工）；不做 OIDC/任意 Agent 兼容/任意文件访问/完整模型安全声明；网关检查与后端文件访问之间的 TOCTOU 仍需后端自身沙箱。


## P1-2 live 车道的 ASK 行为

`--live-model` 只用于验证真实模型调用链。遇到 ASK 时 runner 记录 `decision="ask_user"`、`decision_code=2`、`enforcement_action="block"`，将拒绝结果返回 Agent，并核验后端调用数与文件哈希均未变化。该车道不会要求 reviewer 凭据，也不会创建审批或恢复调用；因此 live 验收不依赖在场 reviewer。
