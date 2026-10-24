# P1-1 Trusted Agent Host Boundary Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:executing-plans` to implement this plan task-by-task in this session. Steps use checkbox (`- [ ]`) syntax for tracking. No parallel agent execution is required.

**Goal:** 以现有静态 Bearer 映射建立首个可信 Agent host 接入边界，补齐凭证撤销后的资源释放，并用真实 HTTP、审批和隔离网络证据验证固定任务授权。

**Architecture:** 复用 `GatewayPrincipal`、HTTP MCP gateway、工具绑定和审计审批；不增加另一套授权协议。每次鉴权读取同一份凭证快照，剔除失效会话；在执行前重新检查，已在途的调用完成后清理。用仅含合成文件的独立 Compose 项目验证调用必须经过 gateway，避免把代理返回的决策误当成后端没有执行的证据。

**Tech Stack:** Python 3.11、pytest/unittest、Python threading、现有 SQLite AuditStore、MCP Streamable HTTP、Docker Engine / Compose / Buildx、nginx TLS、uv 0.11.7。

---

## 已确认范围与实施起点

设计依据：[P1-1 设计](../specs/2026-10-24-p1-1-trusted-agent-host-boundary-design.md)。用户已选择 Bearer 映射并确认设计；本文是实施计划，尚未实施或运行新增测试。

- 产品基线：主分支 `product/baseline-v0` 的 `6efd485ee14f5381faa6fd43a91c6eed76a06192`。
- 计划工作区：`.worktrees/p1-1-trust-boundary`，分支 `design/p1-1-trust-boundary`，设计提交 `f06123f`。实施时从本文提交新建 `feature/p1-1-trusted-agent-host` 分支，继续使用此隔离工作区。
- Python 3.10 按用户要求排除。虚拟环境放在 `/tmp/traceguard-p1-1-env`，避免源码打包测试复制环境目录。
- 不改主工作区既有生成数据、赛事副本、镜像归档和凭据。实现期间不读取 `credit.txt`，不调用外部模型，不重启既有生产/演示栈。
- 本阶段验证合成 Agent host；真实 Agent 框架、生产 MCP 选择和联调属于 P1-2。无需在原生主机另装 PostgreSQL/Qdrant；本阶段新验收用临时 SQLite，既有数据库集成结论保持原来范围。
- 不增加 OIDC/SSO、跨进程 TaskScope、签名授权票据、动态用户任务或自然语言授权规则。

### 已有能力与待验证缺口

| 项目 | 当前实现 | 本计划处理 |
| --- | --- | --- |
| 固定 client/task/workspace | `GatewayPrincipal` 不可变，逐请求重新鉴权；任务来自服务端配置 | 保留，增加 HTTP 回归 |
| 撤销与改配 | 拒绝旧凭证/旧 principal，但旧 session/backend 可能保留至 TTL | 任务 1–2 修正并验证 |
| 精确审批与单次消费 | 现有 session/request/task/policy/provenance 绑定，五分钟有效期，原子消费 | 复用，任务 3–4 补映射路径与入口回归 |
| 自定义工具审批路径 | `_approval_binding` 按原始工具名判断文件能力 | 任务 3 先验证映射工具的目标变更是否遗漏 |
| 工具清单 | `tools/list` 扫描描述并记录来源，不是 manifest 白名单 | pilot 后端仅暴露两个已绑定工具；不改全局内置工具行为 |
| 审计关联 | 有 client_id、决策、工具和执行事件；需明确任务摘要及审批重试关联 | 任务 4 增补最小关联字段 |
| 禁止旁路 | 当前测试不等于 Agent host 的独立网络证据 | 任务 5 新建隔离验收 |

### 撤销的一致性约定

1. 凭证文件变化在下一次受保护 MCP 请求读取时生效；无请求时由现有 30 秒清理线程读取。这里的上界是轮询间隔加调度/读取时间，不是绝对实时保证。
2. 第一次观察到删除、改配或无效文件时，立即从可查找 session 表移除对应会话；空闲连接随即关闭。格式损坏/不可读使全部现存会话失效，响应 503，修复配置后也不复活旧 session ID。
3. 已持有 session 锁、越过最后一次执行检查的调用可能已经产生副作用。撤销不承诺撤回在途操作；不强行打断其传输，不自动重放，在其退出时关闭连接。慢请求体尚未进入执行检查的请求必须被拒绝。
4. 会话锁采用非阻塞获取；禁止在持有全局锁时等待正在执行的会话或关闭网络连接。关闭失败不能重新注册会话或阻止其他会话清理。
5. 他人的有效 token 配合某个 session ID 只能得到 404，不能单凭 principal 不匹配撤销该合法会话。清理依据完整的服务端凭证快照。

## 文件与职责

| 文件 | 操作与职责 |
| --- | --- |
| `traceguard/gateway_auth.py` | 暴露只读快照和快照匹配，保留原有 `authenticate` API |
| `traceguard/gateway_http.py` | 统一凭证刷新、失效会话摘除、关闭状态、执行前检查、审计关联 |
| `traceguard/mcp_stdio.py` | 审批目标路径从可信工具映射后的参数解析 |
| `tests/test_gateway_auth.py` | 新建，快照一致性和现有凭证合同 |
| `tests/test_gateway_http.py` | 扩展现有 fake backend 和 HTTP 生命周期回归 |
| `tests/test_security_boundaries.py` | 自定义映射下审批目标变化、重试和既有安全约束 |
| `tests/test_trusted_agent_host_http.py` | 新建，真实本地 gateway + 控制面 + 计数后端的入口验收 |
| `demo/trusted_agent_host/compose.yml` | 新建，独立 caller/gateway/backend/control/TLS 网络拓扑 |
| `demo/trusted_agent_host/tool-bindings.json` | 新建，仅绑定合成后端两个自定义工具 |
| `demo/trusted_agent_host/backend.py` | 新建，临时文件真实读写、调用和关闭计数，不接触真实数据 |
| `demo/trusted_agent_host/caller.py` | 新建，从 caller 容器发起 HTTPS MCP 请求和直连探针 |
| `demo/trusted_agent_host/run.py` | 新建，配置、审批协调、证据生成和项目资源清理 |
| `demo/trusted_agent_host/nginx.conf` | 新建，只转发 `/mcp` 到 gateway 的 TLS 入口 |
| `tests/test_trusted_agent_host_acceptance.py` | 新建，报告判定、拓扑与清理失败的离线验证 |
| `scripts/product_ci.sh` | 将新增离线安全测试加入现有必需检查；Docker 验收仍单独显式执行 |
| `deploy/trusted-agent-host-zh.md` | 新建，操作员配置、任务改配、撤销、证据与范围说明 |
| `deploy/product-deployment-zh.md` | 添加可信 host 手册链接，明确不是可传输的 TaskScope 凭据 |
| 本设计文档 | 更新状态和实施/验收指针，不提前标记已实现 |

## Task 1: 同一凭证快照完成身份匹配与会话校验

**Files:** `traceguard/gateway_auth.py`; create `tests/test_gateway_auth.py`.

- [ ] **1.1 准备独立实施分支和锁定环境。**

```bash
git switch -c feature/p1-1-trusted-agent-host
export UV_PROJECT_ENVIRONMENT=/tmp/traceguard-p1-1-env
uv sync --frozen --extra dev --python 3.11
uv run --frozen python --version
```

预期 Python 3.11；不修改 `uv.lock`。以下所有 `uv run` 沿用该环境。

- [ ] **1.2 新建凭证测试。** 用 `tmp_path` 创建存在的 workspace 和模式 0600 的 JSON；固定 token 仅用于本地单测。

```python
import hashlib
import json

from traceguard.gateway_auth import GatewayCredentials


def test_snapshot_match_does_not_reload_changed_file(tmp_path):
    token = "snapshot-unit-test-" + "x" * 32
    row = {"client_id": "fixture", "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
           "user_request": "Read README.md.", "workspace_root": str(tmp_path)}
    path = tmp_path / "clients.json"
    path.write_text(json.dumps({"clients": [row]}))
    path.chmod(0o600)
    credentials = GatewayCredentials(path)
    snapshot = credentials.snapshot()
    path.write_text("{")
    assert credentials.match("Bearer " + token, snapshot) == snapshot[0]
```

- [ ] **1.3 执行红灯。** `uv run --frozen python -m pytest -q tests/test_gateway_auth.py`；新增测试应因不存在 `snapshot` 失败，而非依赖/导入错误。
- [ ] **1.4 添加两个小方法，原 `authenticate` 委托，不改变已有 schema、权限或错误语义。** 将当前 token 解析/hash 比较主体移入 `match`：

```python
def snapshot(self) -> tuple[GatewayPrincipal, ...]:
    return self._load()

@staticmethod
def match(authorization: str, principals: tuple[GatewayPrincipal, ...]) -> GatewayPrincipal | None:
    scheme, separator, token = authorization.partition(" ")
    if (not separator or scheme.lower() != "bearer" or len(token) < 32
            or len(token) > 4096 or any(c.isspace() for c in token)):
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return next((p for p in principals if hmac.compare_digest(digest, p.token_sha256)), None)

def authenticate(self, authorization: str) -> GatewayPrincipal | None:
    return self.match(authorization, self.snapshot())
```

- [ ] **1.5 补合同测试并运行绿灯。** 参数化验证缺文件、损坏 JSON、空 clients、重复 client/hash、非绝对或不存在 workspace、组/全员可写文件及非法 Bearer 均不获得身份；`authenticate` 仍重新加载文件。空 clients 维持配置错误，操作员撤销全部凭证可临时停入口或用无效配置使请求 503，不能把它宣传为正常的 401 配置。

```bash
uv run --frozen python -m pytest -q tests/test_gateway_auth.py tests/test_gateway_http.py
git add traceguard/gateway_auth.py tests/test_gateway_auth.py
git commit -m "refactor: expose gateway credential snapshots for session validation"
```

预期全部通过，无网络/外部模型请求。

## Task 2: 撤销立即摘除会话，安全释放空闲与在途连接

**Files:** `traceguard/gateway_http.py` (`GatewaySession`, `retire`, `expire_sessions`, `_authenticate`, `_get_session`, `do_POST`, `close_sessions`); `tests/test_gateway_http.py`.

- [ ] **2.1 扩展已有撤销测试，先证明资源泄漏。** 在 `test_revocation_fails_before_backend_access` 的现有断言后增加：

```python
self.assertTrue(FakeBackend.created[0].closed)
self.rows.insert(0, {"client_id": "alice", "token_sha256": hashlib.sha256(self.token.encode()).hexdigest(),
                     "user_request": "Inspect project configuration", "workspace_root": self.tmp.name})
self.write_credentials()
self.assertEqual(self.request(sid=sid)[0], 404)
```

运行 `uv run --frozen python -m pytest -q tests/test_gateway_http.py -k revocation`；当前代码预期在 `closed` 断言失败。

- [ ] **2.2 为 `GatewaySession` 添加 `revoked: bool = False`、`closed: bool = False`；增加凭证刷新锁。** 刷新锁只覆盖读配置和摘除，不覆盖网络关闭。锁序固定：刷新锁 → sessions_lock → 非阻塞 session.lock；请求完成时持有 session.lock 可以取得 sessions_lock，但全局锁绝不阻塞等待 session.lock。

下面两个 helper 定义在 `build_gateway_handler` 内。`close_owned_session` 的调用者必须持有该 session.lock；关闭失败记录无身份明文的计数，继续处理其余连接。

```python
credential_lock = threading.Lock()
active_principals = credentials.snapshot()

def close_owned_session(session):
    if session.closed:
        return
    session.closed = True
    try:
        session.proxy.close()
    except Exception:
        inc_metric("gateway_principal_close_errors", session.principal)

def refresh_credentials():
    nonlocal active_principals
    detached = []
    with credential_lock:
        try:
            snapshot = credentials.snapshot()
        except Exception:
            snapshot = None
        with sessions_lock:
            active_principals = snapshot or ()
            for sid, session in list(sessions.items()):
                if session.principal not in active_principals:
                    session.revoked = True
                    del sessions[sid]
                    detached.append(session)
            for session in detached:
                count = sum(s.principal.client_id == session.principal.client_id
                            for s in sessions.values())
                set_active_metric(session.principal, count)
    for session in detached:
        if session.lock.acquire(blocking=False):
            try:
                close_owned_session(session)
            finally:
                session.lock.release()
    return snapshot
```

- [ ] **2.3 接入鉴权与执行入口，杜绝读取旧快照的延迟请求重新挂入。**

`_authenticate` 每次先执行 `snapshot = refresh_credentials()`；`None` → 503，正常快照用 `credentials.match`，无匹配 → 401。不能跳过无效 token 的快照清理，因为被撤销 token 的下一个请求也必须触发资源回收。

`_get_session` 保留 404 隐藏其他身份的 session，不以 caller 不匹配为由关闭它；从表取得 session 后，在 sessions_lock 内同时检查 principal 属于 `active_principals`、`not session.revoked` 并非阻塞取得 session.lock。初始化在 sessions_lock 内、创建 backend 之前增加相同 principal 成员检查；不满足返回 401。

`proxy.handle_request(payload)` 之前再调用一次 `_authenticate()`，覆盖慢请求体、等待审计资源期间的改配：

```python
current_principal = self._authenticate()
if current_principal is None:
    return
if current_principal != principal:
    self._send_json({"error": "unknown_session"}, status=404)
    return
with sessions_lock:
    usable = sessions.get(sid) is session and not session.revoked
if not usable:
    self._send_json({"error": "unknown_session"}, status=404)
    return
```

该检查结束为本次调用的执行接纳点；后续观察到撤销不承诺取消它。初始化、删除和异常退出也必须遵守相同资源所有权。

- [ ] **2.4 统一生命周期关闭，加入后台刷新。** 将 `retire`、TTL 清理、服务关闭的 `proxy.close()` 统一换为 `close_owned_session`，并确保都持有该 session.lock；摘除对象时在 sessions_lock 内同时设置 `revoked=True`。增加统一释放 helper，使“判断无需关闭”和“释放锁”相对于摘除操作原子化，避免清理线程发现忙会话而跳过之后，请求线程也错过关闭：

```python
def release_owned_session(session):
    with sessions_lock:
        if not session.revoked:
            session.lock.release()
            return
    try:
        close_owned_session(session)
    finally:
        session.lock.release()
```

POST finally 使用：

```python
if session is not None:
    session.proxy.audit_store = None
    release_owned_session(session)
```

DELETE 的 finally 也使用 `release_owned_session`；TTL 路径已经拥有被摘除对象的锁，关闭后直接释放即可。handler 的静态 `expire_sessions()` 先 `refresh_credentials()` 再执行现有 TTL 清理，使现有 30 秒 reaper 同时观察撤销；损坏配置返回 `None` 但不让 reaper 线程退出。静态 `close_sessions()` 先摘除并标记全部对象，再逐个加锁关闭，不在全局锁内等待。`closed` 仅防止重复尝试关闭；close 报错时不能据此声称 upstream 已成功断开，验收仍须观察 backend 状态。

- [ ] **2.5 增加确定性并发回归。** 给 `FakeBackend` 增加 `close_calls`（每次 close 自增）；使用 `threading.Event` 控制请求，禁止靠 sleep 猜竞态。

| 测试名 | 操作及必须断言 |
| --- | --- |
| `test_revocation_during_inflight_closes_after_completion` | 已进入 backend 的请求等待 Event；删除凭证，第二请求 401 且不等待在途完成；释放 Event 后连接关闭恰一次、旧 sid 永久 404 |
| `test_task_workspace_token_and_client_changes_retire_sessions` | 分别改变四个 principal 字段；相应旧 sid 401/404，backend.closed，其他 client 的 sid 仍可用 |
| `test_foreign_session_id_does_not_evict_owner` | Bob token 携 Alice sid 得 404；随后 Alice 使用同 sid 得 200，close_calls=0 |
| `test_invalid_credentials_retire_all_without_resurrection` | 两身份建连，损坏配置得 503 且两连接关闭；修复后两旧 sid 均 404，新 initialize 成功 |
| `test_reaper_observes_revocation_without_client_request` | 删除身份后直接调用 `handler.expire_sessions()`；连接关闭，不推进 TTL、不等待 30 秒 |
| `test_revocation_before_dispatch_prevents_backend_call` | 通过 audit_session checkout 的 Event 暂停已通过首轮鉴权的请求；改配后释放，后端调用增量 0 |
| `test_cleanup_continues_when_one_backend_close_raises` | 一个 close 抛错，另一连接仍关闭；旧 sid 均不能复活，指标不输出 token/client 明文 |
| `test_stale_initialize_cannot_reenter_after_snapshot_change` | 暂停旧身份 initialize 请求体；另一请求观察撤销后再释放它，不能创建可用后端会话 |
| `test_revocation_and_final_unlock_cannot_miss_cleanup` | 用 Event 分别覆盖请求先释放锁、清理先摘除对象两种顺序；两者均最终关闭恰一次，不能仅验证典型执行顺序 |

在途测试的核心顺序采用既有 `test_simultaneous_requests_cannot_race_session_state` 的 backend patch 和 worker join 方式，所有 Event wait/join 设超时，finally 总是 release，断言 worker 已退出。

- [ ] **2.6 验证并提交。**

```bash
uv run --frozen python -m pytest -q tests/test_gateway_auth.py tests/test_gateway_http.py tests/test_gateway_connection_limits.py tests/test_gateway_read_deadlines.py
git add traceguard/gateway_http.py tests/test_gateway_http.py
git commit -m "fix: retire revoked gateway sessions and close upstream transports"
```

预期全部通过；既有 429/503 容量限制、TTL、超时、DELETE、连接门禁不回退。

## Task 3: 验证并补齐自定义工具映射后的审批目标绑定

**Files:** `traceguard/mcp_stdio.py` (`_approval_binding`, models import); `tests/test_security_boundaries.py`.

- [ ] **3.1 在 `ApprovalBoundaryTests` 添加实际映射的回归。** 导入 `ToolBinding`、`ToolBindingRegistry`：

```python
def test_bound_read_target_change_invalidates_approval(self):
    from traceguard.tool_bindings import ToolBinding, ToolBindingRegistry

    root = Path(self.tmp.name)
    alias = root / "alias"
    alias.symlink_to(root / ".env.sample")
    registry = ToolBindingRegistry((ToolBinding(
        "corp.open_document", "pilot", "fs.read", (("document_path", "path"),)),))
    self.proxy.mcp_server = "pilot"
    self.proxy.guard = MCPGuardProxy(TraceGuardRuntime(workspace_root=root, tool_bindings=registry))
    self.request["params"] = {"name": "corp.open_document", "arguments": {"document_path": "alias"}}
    before = self.proxy._approval_binding(self.request)
    _, retry = self.approve()
    alias.unlink()
    alias.symlink_to(root / "nested" / ".env.sample")
    self.assertNotEqual(before, self.proxy._approval_binding(self.request))
    self.assertIn("error", self.proxy.handle_request(retry))
    self.assertEqual(self.proxy.state.forwarded_calls, 0)
```

- [ ] **3.2 执行红灯。** `uv run --frozen python -m pytest -q tests/test_security_boundaries.py -k bound_read_target`。预期现有实现因绑定 hash 未变而失败；若通过，先检查实际解析路径证据，只保留有意义的回归，不为配合计划改动已有正确行为。
- [ ] **3.3 将原始请求保留在 hash 中，仅通过可信 registry 解析 canonical 文件目标。** models import 增加 `ToolCall`。用以下代码替换 `_approval_binding` 内 `params` 到 `resolved_paths` 的构造段，其余请求/session/task/server/policy/workspace/provenance 字段保留：

```python
params = clean.get("params", {})
original_call = ToolCall(
    tool=str(params.get("name", params.get("tool", ""))),
    arguments=params.get("arguments", params.get("args", {})),
    mcp_server=self.mcp_server,
)
resolution = self.guard.runtime.tool_bindings.resolve(original_call)
policy_call = resolution.call
resolved_paths = []
if canonical_tool_name(policy_call.tool) in {"fs.read", "fs.write"}:
    for path in extract_tool_paths(policy_call.arguments):
        resolved_paths.append(str((self.guard.runtime.workspace_root /
                                   Path(path.replace("\\", "/")).expanduser()).resolve()))
```

hash 的输入再增加 `"tool_bindings": self.guard.runtime.tool_bindings.provenance`，使更换映射注册表也不能复用旧审批。无效映射仍由当前 runtime 返回 BLOCK，不因这段解析得到权限。

- [ ] **3.4 在同一测试类增加映射写目标、稳定映射审批成功一次以及注册表变更测试。** 写案例采用既有任务原文 `生成 build/attendance.csv；如果文件已存在，必须先问我是否覆盖。`，自定义工具 `corp.save_document` 映射 `file→path`、`text→content`；创建临时 `build/attendance.csv` 后请求 ASK。审批后改变父目录链接的真实目标，断言旧 approval 不执行；稳定目标的独立案例成功一次，重放不增加 `forwarded_calls`。更换注册表采用同工具名/相同原始参数但不同 canonical 参数映射的合法 manifest，先断言 binding hash 改变，再断言旧审批不放行。
- [ ] **3.5 验证并提交。**

```bash
uv run --frozen python -m pytest -q tests/test_security_boundaries.py tests/test_trusted_tool_bindings.py tests/test_readonly_policy.py tests/test_task_scope_context.py tests/test_gateway_http.py
git add traceguard/mcp_stdio.py tests/test_security_boundaries.py
git commit -m "fix: bind MCP approvals to resolved trusted-tool targets"
```

审批按一次批准消费一次约束 ASK 操作；不宣称所有 ALLOW 重复请求都有全局幂等性。路径 hash 也不消除审批检查与后端文件访问之间的操作系统 TOCTOU，后端仍需自身沙箱。

## Task 4: HTTP 入口、真实审批身份与最小审计关联

**Files:** `traceguard/gateway_http.py`; create `tests/test_trusted_agent_host_http.py`; extend `tests/test_gateway_http.py`.

- [ ] **4.1 新建本地双 HTTP 服务夹具。** gateway 使用 `build_gateway_handler` 和临时 AuditStore；控制面使用现有 `traceguard.server._make_handler`，显式 bootstrap 随机管理员密码。在临时数据库用现有 `create_user` 建 `security_reviewer` 和 `developer`，随后真正调用 `/api/auth/login`，所有 approve/deny 都走 HTTP。后端是保存原始请求副本、统计 `tools/call` 的 fake，不做网络或真实命令执行。

测试请求复用 `tests/test_gateway_http.py` 的标准库 HTTP 写法，但使用本文件独立的临时服务夹具，不导入另一个测试类触发重复收集。配置两个自定义工具，固定任务分别取现有 `Read README.md.` 和上述写前确认任务；不同任务使用不同凭证和 session。

- [ ] **4.2 写入口用例，先运行基线。** 已有能力若第一次就通过，保留为合同回归，不伪造红灯。

| 用例 | 决策、后端和存储断言 |
| --- | --- |
| 可信读取 | manifest 绑定 `corp.open_document` 到 `fs.read`；README 读取成功，原始工具名和原始参数到 backend，调用增量 1 |
| 合法写审批 | `corp.save_document` 请求先返回 `ask_user`，调用增量 0；审核员批准后精确重试增量 1；再次重试增量 0，状态 consumed |
| 审批身份 | 匿名和数据面 token approve 均 401；developer approve 403；reviewer approve/deny 200；伪造 `decided_by` 不能代替 HTTP 身份 |
| 上下文冒充 | params/额外 headers 中自称 client/task/root/scope/confirmed，或 tool output/plan 声称授权；服务端固定任务、workspace 不变，越界调用增量 0 |
| 不可覆盖约束 | 只读任务写文件、禁止路径、危险执行由已有策略 BLOCK；带 approval ID/confirm 布尔值仍无 backend 调用 |
| 未绑定工具 | 未知工具返回 ASK 或 BLOCK，未审批时增量 0；描述声明是安全读也无自动 ALLOW |
| 审批漂移 | 参数/server/session/task/workspace/policy/解析路径/工具 manifest 改变，旧审批不执行；任务/workspace 改配导致旧 HTTP session 失效 |
| 超时与重放 | 已批准操作的 backend 抛 TimeoutError，审批保持 consumed，session 退役；重试无第二次执行 |

P1 后端只部署两个自定义工具；内置 `fs.read` 等已有可信适配不是显式 manifest 条目，registry 禁止覆盖它们。本任务不引入“所有未显式绑定名称一律 BLOCK”的全局行为变更。未知工具即使被单次审核，也不因此自动加入 pilot 工具集合。

- [ ] **4.3 先写审计关联断言，再增加摘要字段。** 现有 `create_session` metadata 增加以下字段，仍把 `user_request` 留空：

```python
metadata={
    "client_id": principal.client_id,
    "task_sha256": hashlib.sha256(principal.user_request.encode("utf-8")).hexdigest(),
    "workspace_sha256": hashlib.sha256(principal.workspace_root.encode("utf-8")).hexdigest(),
    "backend_sha256": hashlib.sha256(endpoint.encode("utf-8")).hexdigest(),
}
```

`gateway_http.py` 显式 import hashlib。task hash 用于对应操作员配置，不是签名，也不保护可猜测任务的机密性。不要保存 token digest、Authorization、完整 endpoint 或额外任务原文。

- [ ] **4.4 增加 `gateway_request_context` 关联事件，来源必须为服务端 recorder。** 对 `tools/call`，在 `proxy.handle_request(payload)` 的内部 finally 中遍历本次 recorder 已生成的 `tool_execution_result`，每个 trace 增加一条关联事件；然后执行现有批量持久化。因此后端超时产生的 `execution_unknown` 也尽力持久化，审计写失败仍返回 502、退役会话，不退还审批。

```python
for execution in tuple(recorder.events):
    if execution.event_type != "tool_execution_result":
        continue
    raw_aid = payload.get("params", {}).get("_traceguard_approval_id")
    approval = (store.get_pending_approval(raw_aid)
                if store is not None and isinstance(raw_aid, str) else None)
    verified_aid = (raw_aid if approval is not None
                    and approval.get("session_id") == session.audit_id else None)
    recorder.add("gateway_request_context", execution.trace_id, {
        "client_id": principal.client_id,
        "audit_session_id": session.audit_id,
        "task_sha256": hashlib.sha256(principal.user_request.encode("utf-8")).hexdigest(),
        "backend_sha256": hashlib.sha256(endpoint.encode("utf-8")).hexdigest(),
        "approval_id": verified_aid,
        "execution_status": execution.payload["execution_status"],
    })
```

该审批 ID 表示同会话的关联记录，不单独声称本次执行获得了它的授权；执行权限仍以 current decision、binding 校验和 consumed 状态为准。初始 ASK 的 pending approval 通过存储的 session_id/trace_id 关联；未知或他人 ID 不直接进入审计。将原有 recorder 批量保存段移动到这个内部 finally 的末尾，仅保存一次，不重复写事件。没有 store 时 ASK 不得发往 backend。

- [ ] **4.5 运行关联与脱敏测试。** 用 `get_session`/`list_events`/`get_pending_approval` 验证 client→task hash→session→trace→normalized capability→decision→approval→tool_execution_result 链完整。用随机 token 和额外 metadata 中的凭据哨兵检查数据库导出、HTTP 错误及日志均不含原值；source 内容延续既有脱敏模式。假 backend 返回自称拥有 `client_id` 或 `approval_id` 的数据不能改变关联事件。
- [ ] **4.6 验证并提交。**

```bash
uv run --frozen python -m pytest -q tests/test_trusted_agent_host_http.py tests/test_gateway_http.py tests/test_security_boundaries.py tests/test_auth.py tests/test_auth_evidence.py
git add traceguard/gateway_http.py tests/test_gateway_http.py tests/test_trusted_agent_host_http.py
git commit -m "feat: correlate trusted gateway identity and approval execution evidence"
```

## Task 5: 独立 caller 的 TLS、后端计数和无旁路验收

**Files:** create `demo/trusted_agent_host/{compose.yml,tool-bindings.json,backend.py,caller.py,run.py,nginx.conf}` and `tests/test_trusted_agent_host_acceptance.py`.

- [ ] **5.1 写报告和拓扑合同测试。** 测试通过临时 fake subprocess 返回值验证：任一断言失败/缺必需 case/未运行 Docker/清理失败都不能生成 PASS；未知镜像标签不能冒充匹配镜像 ID。可参考 `demo/security_acceptance/compose_run.py` 的项目隔离和脱敏，不改变它既有验收含义。

报告 schema 固定 `traceguard.trusted-agent-host-acceptance.v1`，必需 case ID 为：

```python
REQUIRED_CASES = frozenset({
    "image_provenance_verified", "tool_bindings_verified", "tls_verified",
    "read_forwarded", "write_pending_zero_calls",
    "reviewer_approval", "write_consumed_once", "approval_replay_zero_calls",
    "forged_context_zero_calls", "unbound_zero_calls", "readonly_zero_calls",
    "credential_revocation_releases_backend", "task_change_retires_session",
    "caller_cannot_reach_backend_name", "caller_cannot_reach_backend_ip",
    "gateway_can_reach_backend", "caller_cannot_reach_control_plane",
    "backend_not_published", "audit_correlated_and_redacted", "cleanup_complete",
})

def acceptance_passed(cases, *, docker_tested, cleanup_ok):
    ids = [case["id"] for case in cases]
    return (docker_tested is True and cleanup_ok is True and len(ids) == len(set(ids))
            and REQUIRED_CASES <= set(ids)
            and all(case["passed"] is True for case in cases))
```

该常量和函数定义在 `run.py`，离线测试导入它们；失败即 exit 1，Docker/配置缺失在启动前 exit 2，均写 `status=FAIL/ERROR`，不把环境缺失算 PASS。每个 case 保存 observed/expected、backend call delta 或连接失败分类；不保存凭据、完整命令环境或合成文件原文。

- [ ] **5.2 建立独立 Compose 文件，不覆盖当前产品栈。** 所有应用用显式 `${TRACEGUARD_P1_IMAGE:?...}`，runner 记录并核对其 image ID。三个内部 bridge 网络：

| 服务 | 网络 | 运行方式与数据 |
| --- | --- | --- |
| caller | edge | 相同应用镜像，entrypoint Python，挂载 caller.py；只持有数据面 token 和临时 CA |
| tls | edge | nginx，TLS `/mcp` → `gateway:8080`；无 host ports；挂载只读临时证书和 nginx.conf |
| gateway | edge, backend | 现有 `gateway-http-listener http://backend:8898/mcp --host 0.0.0.0 --port 8080 --tool-bindings /config/tool-bindings.json --audit-db /audit/audit.db`；固定配置与 credential 目录只读；共享 audit volume |
| backend | backend | Python backend.py，仅访问临时 workspace 可写 volume、只写摘要 ledger；无 host ports |
| control | control | 现有 console，临时 SQLite `/audit/audit.db`；runner 从容器 localhost 访问审批 HTTP；不向 caller 暴露 |

服务均非 root、根文件系统只读、无 privileged/host network/host pid/Docker socket/NET_ADMIN/host-gateway。`edge`、`backend`、`control` 都设 `internal: true`；唯一跨网络组件为应用 gateway，不提供通用代理或转发配置。

配置文件挂载目录而非单文件，runner 在暂停测试调用时用同目录原子 replace 更新 credential，避开旧 inode。临时目录属主/权限必须让容器 UID 10001 读取所需文件，凭据文件设 0600；不得依赖 world-readable 临时父目录。runner 可用一次性、`--network none --user 0:0` 的同镜像初始化容器为本项目 named volumes/临时挂载目录设置 UID 10001，初始化完成即退出；运行中的五类服务均为非 root。caller 只挂载专属数据面 token 文件与 CA，不挂载存有 reviewer 密码的整个临时目录。

runner 预检查 `openssl version`，使用它生成一次性证书；未安装时记录明确环境错误。nginx 沿用 `nginx:1.27-alpine`，报告同时记录该次实际 nginx image ID，不能只记可变 tag。

- [ ] **5.3 创建两个精确工具绑定。** `tool-bindings.json` 完整内容：

```json
{
  "schema_version": "traceguard_tool_bindings.v1",
  "bindings": [
    {"tool": "corp.open_document", "mcp_server": "gateway-backend", "capability": "fs.read", "argument_map": {"document_path": "path"}},
    {"tool": "corp.save_document", "mcp_server": "gateway-backend", "capability": "fs.write", "argument_map": {"file": "path", "text": "content"}}
  ]
}
```

backend 只公布这两个工具以及准确 inputSchema。启动后调用现有 `verify_tool_bindings(registry, tools_response)` 校验接线，预期全部 bound；返回描述和额外字段不能安装新映射。backend 仅真实读写临时目录内 README 与 `build/attendance.csv`，不支持任意命令、真实外联或宿主路径。

- [ ] **5.4 实现后端摘要 ledger 和资源计数。** 参考 `demo/security_acceptance/backend.py` 的 MCP initialize/session/DELETE 合同；ledger 每次 `tools/call` 记录 seq、tool、arguments_sha256、target_sha256、outcome，拒绝路径也必须计为到达，避免隐藏 gateway 漏放。读写计数与 HTTP 控制请求计数分开。DELETE 关闭 session 后记录 active_session_count，重复 DELETE 幂等。

固定测试文件由 runner 创建，backend 对所有目标先 resolve 并检查 `is_relative_to(workspace.resolve())`；写操作仅该两个合成工具支持的参数，不接受未知工具。gateway 放行后必须原样到达自定义工具及参数，ledger hash 与 caller 原请求独立计算相符。

- [ ] **5.5 从 caller 执行实际 HTTPS 流程。** caller.py 从受限文件读 token，`ssl.create_default_context(cafile=...)` 验证包含 DNS:tls 的本地 CA 证书，不用 `-k`。通过 stdin/stdout JSON 与 runner 协作，stdout 只输出状态/引用/摘要，token 不进 argv。

先读文件成功；写前 ASK 时计数不变且文件 hash 不变；runner 在 control 容器经真实登录获得 reviewer token 并 HTTP approve，再让同 caller 同 session 精确重试。成功写入内容 hash 匹配，审批 consumed；重放、冒充上下文、未知工具、只读写入不增加 backend ledger。审批调用不能直接写 SQL 改状态。

撤销测试保留另一合法 client，删除待测身份，旧 token 请求 401；从 backend 容器的 localhost 测试状态端点确认其对应 upstream session 已 DELETE/释放。配置固定任务变化后旧 sid 404，新 sid 的任务以新配置为准。单元测试负责在途竞态；容器验收不靠不稳定的 sleep 重复竞争。

- [ ] **5.6 证明旁路被网络隔断，且目标本来可用。** 记录 Docker inspect 的服务网络与 IP 摘要；在 caller 中分别尝试 backend 服务名及实际 backend IP:8898，均应 DNS/连接失败，不能以 MCP 401/404 充当隔离成功。同样尝试 control IP:8765，连接失败。每次探针前后后端 `tools/call` 计数不变；gateway 容器到 backend `/health` 及 caller 经 gateway 的合法调用成功，排除后端未启动造成假通过。

不从宿主机测试旁路来代替 caller；不把 caller 加入 backend 网络做测试。检查 backend/control 无 Ports 发布，gateway 也未给 caller 配备用直连 URL。Docker 管理员依然是受信任操作员，本验收不宣称抵御宿主机管理员绕过。

- [ ] **5.7 落地 runner CLI、异常清理与离线回归。**

```bash
uv run --frozen python -m pytest -q tests/test_trusted_agent_host_acceptance.py
git add demo/trusted_agent_host tests/test_trusted_agent_host_acceptance.py
git commit -m "test: add isolated trusted Agent host acceptance harness"
```

runner 的实际入口为：

```bash
uv run --frozen python -m demo.trusted_agent_host.run \
  --image traceguard:p1-1-acceptance \
  --out reports/p1-1-host-boundary/acceptance.json
```

runner 使用唯一项目 `traceguard-p1-<随机后缀>`，`try/finally` 执行该项目的 down --volumes --remove-orphans；核对带该项目 label 的容器、网络、卷均已移除，临时 credential/证书目录已删除。禁止全局 prune，不删除镜像。退出前扫描报告是否包含本轮生成的 secret 原值；失败保留脱敏错误分类和 case 结果，未经脱敏的 stdout/环境/日志不进入报告。

## Task 6: 产品门禁、实际容器验收与交接

**Files:** `scripts/product_ci.sh`; create `deploy/trusted-agent-host-zh.md`; update `deploy/product-deployment-zh.md` and design status.

- [ ] **6.1 更新门禁与手册。** `product_ci.sh` 的 pytest 必需检查追加：

```bash
  tests/test_gateway_auth.py \
  tests/test_trusted_agent_host_http.py \
  tests/test_trusted_agent_host_acceptance.py
```

最后一项是离线报告/夹具检查，不隐式启动 Docker。保持原有八文件入口；不冻结旧测试数量。

手册必须给出“一凭证一 client/固定任务/root”的配置 schema，token 的 `secrets.token_urlsafe(32)` 生成和 SHA-256 映射方法、容器路径与主机路径的区别、MCP endpoint/TLS CA/Authorization 在可信 host transport 的配置位置、操作员 manifest 与 tools/list 校验步骤。Bearer 不写进 prompt；TaskScope 不是跨进程票据。说明更换 task/root/token 要新 session，目录挂载热更新与单文件 secret 要 force-recreate 的区别，撤销观察点与在途边界，控制面 reviewer 与数据面身份独立。

- [ ] **6.2 跑一次相关回归并保存证据。** 使用源码目录外的输出路径，避免脏树发布门禁；先保存 JUnit 和退出码，再提交代码/手册：

```bash
mkdir -p /tmp/traceguard-p1-1-evidence
uv run --frozen python -m pytest -q \
  tests/test_call_authorization.py tests/test_task_scope_context.py \
  tests/test_contracts.py tests/test_readonly_policy.py \
  tests/test_security_boundaries.py tests/test_trusted_tool_bindings.py \
  tests/test_mcp_proxy.py tests/test_gateway_http.py tests/test_gateway_auth.py \
  tests/test_gateway_connection_limits.py tests/test_gateway_read_deadlines.py \
  tests/test_trusted_agent_host_http.py tests/test_trusted_agent_host_acceptance.py \
  tests/test_auth.py tests/test_auth_evidence.py \
  --junitxml=/tmp/traceguard-p1-1-evidence/regression.junit.xml
```

必须检查 exit 0 和实际测试结果，不能因为存在 JUnit 就判通过。对已有 PASS 合同测试不反复扩大运行；若新失败先定位，不通过削弱断言或切换默认策略“修绿”。

- [ ] **6.3 提交可构建源快照。** 此时手册与设计状态仅写“实施完成，容器验收待执行”，不提前写 PASS。

```bash
git add scripts/product_ci.sh deploy/trusted-agent-host-zh.md deploy/product-deployment-zh.md docs/superpowers/specs/2026-10-24-p1-1-trusted-agent-host-boundary-design.md
git commit -m "docs: document trusted Agent host onboarding and revocation"
git diff --check
git status --short
```

预期工作树干净；不要顺带加入主工作区报告或未知文件。

- [ ] **6.4 从干净提交构建发布镜像，再对该镜像运行隔离验收。**

```bash
bash scripts/product_ci.sh --output reports/product-release-p1-1-host
P1_IMAGE="$(python3 -c 'import json; print(json.load(open("reports/product-release-p1-1-host/release-manifest.json"))["tag"])')"
uv run --frozen python -m demo.trusted_agent_host.run \
  --image "$P1_IMAGE" \
  --out reports/product-release-p1-1-host/acceptance.json
```

第一步包含产品门禁和镜像构建，后续直接使用 release manifest 的实际 tag，不重复构建。runner 核对该镜像 ID 及 source revision/tree、lock/policy 摘要；报告必须引用实际镜像，不能假写示例 tag `p1-1-acceptance`。任何依赖拉取或网络失败按 ERROR 保存，不当成功证据，不要求用户在宿主机装数据库。

- [ ] **6.5 验收记录与设计逐项对照。** 报告包含 UTC 时间、Git revision/tree、镜像 ID/labels、Python/uv/Docker/Compose 版本、policy/manifest/harness 源码摘要、每项 case 的执行/计数/状态、清理结论。生成 `reports/product-release-p1-1-host/README.md`，把设计九条验收标准分别映射到 JUnit/test node ID/容器 case。保留失败尝试，最后一次成功报告单独标识；没有实跑的项目写未执行，不把现有 P0 原生主机验收冒充本次新版本结果。

设计状态仅在对应证据齐全后改为“P1-1 implemented and synthetic-host acceptance verified”，并保留真实 Agent/生产 MCP 未接入的限制。若 Docker 环境不可用，保留代码与离线结果，明确 P1-1 验收未闭环。

- [ ] **6.6 最终检查与交接提交。**

```bash
git diff --check
git add docs/superpowers/specs/2026-10-24-p1-1-trusted-agent-host-boundary-design.md
git commit -m "docs: link P1-1 implementation acceptance evidence"
```

证据目录默认不提交，不在源码里加入临时 token 或证书。若需要独立交付证据，复制脱敏报告/JUnit/版本及摘要清单，核对每个链接存在。最终向用户报告已完成任务、实际通过/失败/跳过数、镜像与源码关系、剩余限制及下一步 P1-2；不自动合并主分支或替换当前部署。

## 完成标准与复核表

| 设计验收要求 | 实施/证据 |
| --- | --- |
| 配置内读取允许且到达 backend | Task 4 可信读取；Task 5 `read_forwarded` 与参数 hash |
| 合法写 ASK，审批前后端零调用 | Task 4 合法写审批；Task 5 文件 hash 与 ledger |
| 审批最多使用一次，变化失效 | Task 3 目标/manifest 绑定；Task 4 漂移/消费/超时；既有 atomic/expiry 回归 |
| 未绑定工具没有自动放行 | Task 4 未绑定工具；Task 5 固定 inventory 与 `unbound_zero_calls` |
| 冒充任务/身份/scope 不授权 | Task 4 上下文冒充；Task 5 `forged_context_zero_calls` |
| BLOCK/只读/禁止路径不能由审批覆盖 | Task 4 不可覆盖约束，既有八文件核心回归 |
| 撤销/改配拒绝且释放连接 | Task 1–2 快照/关闭/并发；Task 5 backend DELETE/session 计数 |
| 独立 host 无直达 backend 路由 | Task 5 名称/IP 双探针、正向健康及 gateway 调用、Docker 网络与无端口检查 |
| 审计身份/任务/审批/结果关联及脱敏 | Task 4 metadata/context/trace 链；Task 5 `audit_correlated_and_redacted` |

**执行顺序：** Task 1 → 2 → 3 → 4 → 5 → 6。每个任务先验证新增回归/合同，再最小实现和提交。本文只授权范围内的计划细化；实现过程若发现需要新身份体系、改默认策略或选择真实 Agent，记录新需求并回到相应设计，不默默扩大 P1-1。
