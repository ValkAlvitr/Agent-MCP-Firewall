# Authenticated Multi-User SOC/RBAC Design

日期：2026-07-18  
状态：设计已获用户确认，待实现计划

## 目标

为现有本地 Web Console 增加可审计的多用户认证和三角色 RBAC，并提供登录、登出、会话过期/撤销和受保护 API；保持 SQLite、本地离线运行和既有审计/trace 数据兼容，不引入多租户或外部身份提供商。

## 方案

采用 SQLite opaque session：用户密码使用 Python 标准库 PBKDF2-HMAC-SHA256 加盐摘要；登录成功后生成高熵 bearer token，SQLite 只保存 token 的 SHA-256 hash、生命周期和撤销状态。请求支持 `Authorization: Bearer`，浏览器 Console 使用 HttpOnly、SameSite=Lax cookie。服务端不采用 JWT 或外部 OAuth/OIDC。

## 数据模型与生命周期

新增 SQLite 表：

- `users`：`id`、唯一 `username`、`password_hash`、`role`、`enabled`、创建/更新时间。
- `auth_sessions`：`id`、`user_id`、唯一 `token_hash`、`created_at`、`expires_at`、`revoked_at`、`last_seen_at`、安全的 user-agent 摘要。
- `auth_events`：认证结果、user id、角色、路由、结果和时间；不保存密码、token、原始请求体或私有路径。

密码 hash 编码必须包含算法、迭代参数、salt 和 digest，验证使用恒定时间比较。token 仅在登录响应中返回一次，数据库和审计事件只保存 token hash。登出设置 `revoked_at`；过期、撤销、禁用用户和无效 token 均 fail-closed。首次启动通过显式 bootstrap 配置创建 admin，禁止隐式默认密码。

## API 与认证

- `POST /api/auth/login`：校验凭据，成功返回 token 和安全用户摘要；失败统一返回 401，不区分用户不存在或密码错误。
- `POST /api/auth/logout`：撤销当前 bearer/cookie session。
- `GET /api/auth/me`：返回 `id`、`username`、`role`、`enabled`，不返回密码或 token。
- `Authorization: Bearer <token>` 是 API 认证方式；浏览器使用受限 Path 的 HttpOnly、SameSite=Lax cookie，token 不写入 HTML。
- 所有 `/api/*` 默认需要认证，`/api/health` 保持匿名只读。
- 未配置 bootstrap admin 时，受保护 API 返回 503 `auth_not_configured`，避免弱默认密码。

请求同时提供 header 和 cookie 时必须拒绝，错误 scheme、空/超长 token 和畸形 cookie 均返回 401。认证失败和权限不足分别使用 401/403，响应不泄露用户存在性、密码校验细节或 session 状态。

## RBAC 矩阵

- `admin`：用户管理、MCP server/config、policy 编辑/发布/回滚、scenario draft promote、setup 操作、审批和 recovery 状态变更。
- `security_reviewer`：查看 sessions/traces/reports/alerts，执行 approval、memory quarantine/review、SOC 导出；禁止用户管理、策略发布、MCP 配置写入和 setup 安装。
- `developer`：只读 sessions/traces/reports、scenario coverage、alignment/evaluation 和 policy simulation；禁止审批、策略写入、MCP/config/setup/recovery 变更。

所有敏感成功操作和 401/403 拒绝写入 `auth_events`，仅记录稳定 user id、角色、路由、事件类型和结果。

## 迁移与兼容性

SQLite migration 必须幂等地创建认证表和索引，不改变既有 sessions、trace_events、scenario_results、pending_approvals、MCP config 或 memory source 数据。已有数据库在未配置 bootstrap admin 时保持可读，但受保护 API 不允许匿名访问。

## 测试与证据

先补测试，再实现代码。测试覆盖：

1. PBKDF2 hash/verify、错误密码恒定失败和 hash 格式校验。
2. login/logout、过期、撤销、禁用用户和多并发 session。
3. Bearer/cookie 解析、header-cookie 冲突、匿名 health、401/403/503 响应。
4. 三角色完整 RBAC 矩阵和敏感路由拒绝。
5. auth event 脱敏、既有 SQLite 数据兼容、migration 幂等。
6. deterministic auth evidence 只记录角色、权限结果、事件类型和 schema/version，不记录 token、密码、原始 session 值或临时路径。

普通测试和 `run_checks.sh` 必须保持离线，不增加 API key 或公共网络请求，并继续通过既有 810+ 测试。

验收条件：

- 未配置 bootstrap 时 protected API 安全返回 503；
- 配置 admin 后三角色可登录，权限矩阵无越权；
- token hash、密码和敏感请求字段不进入数据库外证据；
- 旧 SQLite 数据 migration 后原有功能保持可用；
- 认证 evidence、测试和文档可重复生成且不含 secrets。

## 非目标

- 不实现多租户、tenant/policy namespace 或跨租户隔离。
- 不接入 JWT、OAuth/OIDC、LDAP 或外部 IAM。
- 不引入前端框架重写；沿用现有轻量 Console。
- 不改变 TraceGuard policy decision、MCP transport 或现有 provenance schema。

