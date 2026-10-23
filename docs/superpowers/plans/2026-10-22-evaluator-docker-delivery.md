# 评委 Docker 演示包实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 在 `/home/lt/traceguard-docker` 交付可直接加载的 TraceGuard 演示镜像、完整筛选项目副本和中文运行手册，默认自动运行离线攻击流及登录后的定时 CVE 场景。

**Architecture:** 从 `/home/lt/traceguard` 复制经过清理的竞赛提交副本，在副本中添加仅供容器使用的 Docker/Compose 入口。Compose 使用同一非 root 镜像分别运行网页、5 秒本地攻击流和 Streamable HTTP MCP mock；网页在登录会话建立后立即并每 10 秒调用一次已有 CVE 路由。评委验收通过一次性 Compose 服务运行，运行状态存入卷，API key 不进入构建上下文或镜像。

**Tech Stack:** Docker Engine、Docker Compose v2、Python 3.11、现有 TraceGuard runtime 与 SQLite 存储、浏览器原生 JavaScript、Node.js 内建测试运行器。

---

## 文件结构

- 创建 `/home/lt/traceguard-docker/project/`：筛选后的完整项目副本；排除环境文件、数据库、凭据、缓存、字节码与助手配置。
- 修改 `project/demo/auth_server.py`：仅在显式容器开关启用时接受非回环监听地址。
- 修改 `project/demo/traceguard-demo.html` 与 `project/demo/traceguard-demo.js`：加载自动 CVE 控制器，并在已认证的页面会话启动定时实验。
- 创建 `project/demo/auto-cve-demo.js`：无 DOM 依赖的随机 CVE 调度器，便于用 Node 假时钟验证节拍、重入与停止行为。
- 创建 `project/tests/frontend/test_auto_cve_demo.test.js`：自动 CVE 调度器单元测试。
- 创建 `/home/lt/traceguard-docker/Dockerfile`、`.dockerignore`、`compose.yaml`：构建及运行统一评委镜像。
- 创建 `/home/lt/traceguard-docker/README.md`：中文说明，包含 `docker load`、启动、注册、自动演示、MCP、离线验收与停止流程。
- 创建 `/home/lt/traceguard-docker/manifest.sha256`：交付目录文件哈希清单。
- 创建 `/home/lt/traceguard-docker/traceguard-evaluator.tar`：可直接 `docker load` 的镜像归档。
- 修改当前仓库 `docs/superpowers/plans/2026-10-22-evaluator-docker-delivery.md`：实施核对记录；项目代码只在隔离交付副本中改动。

## Task 1: 建立干净的交付源码副本

**Files:**
- Create: `/home/lt/traceguard-docker/project/**`
- Source: `/home/lt/traceguard/**`

- [ ] **Step 1: 检查来源文件清单与输出目录状态**

Run: `test -f /home/lt/traceguard/FILE_MANIFEST.json && test ! -e /home/lt/traceguard-docker`
Expected: manifest 存在，独立交付目录尚不存在。

- [ ] **Step 2: 建立交付目录并复制筛选后的项目副本**

Run `rsync -a`，排除 `.env*`、`.git/`、`.pytest_cache/`、`__pycache__/`、`*.pyc`、`.venv/`、`data/*.db*`、本地运行日志及开发助手目录；保留程序、tests、policies、scenarios、demo、docs、固定实验报告和必要第三方 notices。

Run: `du -sh /home/lt/traceguard-docker/project && test ! -e /home/lt/traceguard-docker/project/data/traceguard.db`
Expected: 副本明显小于当前 2.3 GB 工作树，且没有 SQLite 运行数据库。

- [ ] **Step 3: 扫描副本中的环境文件与密钥型配置**

Run: `find /home/lt/traceguard-docker/project -type f \( -name '.env' -o -name '.env.*' \) -print`
Expected: 无输出。对 token/key 特征只输出命中文件路径和数量，不打印匹配文本；只保留已知合成攻击夹具。

## Task 2: 允许容器显式监听，同时保持默认回环保护

**Files:**
- Modify: `/home/lt/traceguard-docker/project/demo/auth_server.py`
- Test: `/home/lt/traceguard-docker/project/tests/test_demo_auth.py`

- [ ] **Step 1: 添加容器监听开关的失败测试**

新增测试确认 `create_server("0.0.0.0", 0, users_file)` 默认仍抛出 `ValueError`，`create_server(..., allow_non_loopback=True)` 可绑定并随后关闭 server；CLI 的环境变量只有精确值 `1` 开启此参数。

- [ ] **Step 2: 运行目标测试确认新增分支尚未实现**

Run: `python -m pytest /home/lt/traceguard-docker/project/tests/test_demo_auth.py -k non_loopback -q`
Expected: 新增显式容器开关用例失败，既有默认拒绝用例通过。

- [ ] **Step 3: 实现最小显式开关**

给 `create_server` 增加默认 `False` 的 `allow_non_loopback` 参数；`main()` 读取 `TRACEGUARD_DEMO_ALLOW_NON_LOOPBACK == "1"` 并传递该值。非回环监听仍必须显式启用。

- [ ] **Step 4: 运行认证服务回归**

Run: `python -m pytest /home/lt/traceguard-docker/project/tests/test_demo_auth.py -q`
Expected: 全部认证测试通过。

## Task 3: 增加登录后的自动随机 CVE 调度器

**Files:**
- Create: `/home/lt/traceguard-docker/project/demo/auto-cve-demo.js`
- Modify: `/home/lt/traceguard-docker/project/demo/traceguard-demo.html`
- Modify: `/home/lt/traceguard-docker/project/demo/traceguard-demo.js`
- Create: `/home/lt/traceguard-docker/project/tests/frontend/test_auto_cve_demo.test.js`

- [ ] **Step 1: 写自动 CVE 调度器失败测试**

覆盖四项行为：启动后立即只运行一个有效 CVE ID；每轮结束后按 10,000 ms 排程下一轮；上轮未完成时不并发；`stop()` 会取消计时并阻止后续调用。注入确定性 `pick`、`setTimeout`、`clearTimeout` 与 `run` 函数，测试不得等待真实十秒或访问网络。

- [ ] **Step 2: 用 Node 内建测试运行器确认失败**

Run: `node --test /home/lt/traceguard-docker/project/tests/frontend/test_auto_cve_demo.test.js`
Expected: 因调度器模块未创建而失败。

- [ ] **Step 3: 实现可控的单路调度器并接入页面**

实现 `createAutoCveDemo({cveIds, run, onResult, onError, intervalMs, pick, setTimeoutFn, clearTimeoutFn})`，要求 CVE ID 非空、在配置列表中随机选取、同一时间最多一个 `run`。将它作为 `traceguard-demo.js` 前的静态资源加载。仅在首次 `refreshDemoSnapshot()` 成功后启动；成功时保存本地 CVE 结果、调用 `acceptServerEvents([payload.event])` 并刷新页面；失败只记录一次可见提示并继续下一轮。自动任务不显示阻塞手动操作的全屏 modal。

- [ ] **Step 4: 运行调度器测试及静态资源检查**

Run: `node --test /home/lt/traceguard-docker/project/tests/frontend/test_auto_cve_demo.test.js`
Expected: 所有调度器测试通过；HTML 在主脚本前引用控制器。

- [ ] **Step 5: 运行认证及现有前端测试**

Run: `python -m pytest /home/lt/traceguard-docker/project/tests/test_demo_auth.py -q && node --test /home/lt/traceguard-docker/project/tests/frontend/test_defense_chain.test.js`
Expected: 两组测试通过。

## Task 4: 创建评委 Docker/Compose 交付入口

**Files:**
- Create: `/home/lt/traceguard-docker/Dockerfile`
- Create: `/home/lt/traceguard-docker/.dockerignore`
- Create: `/home/lt/traceguard-docker/compose.yaml`

- [ ] **Step 1: 准备 Compose 服务定义**

以 `traceguard-evaluator:2026-10-22` 为唯一镜像：`demo` 运行 auth server (`0.0.0.0:8766`，显式容器开关为 `1`)，`attack-stream` 运行 `python demo/run_attack_stream.py --mode simulated --rounds 0 --interval 5`，`mcp` 运行 Streamable HTTP mock (`0.0.0.0:8898`)。宿主机端口写成 `127.0.0.1:8766:8766` 和 `127.0.0.1:8898:8898`。用共享命名卷挂载 `/app/data`，用独立卷挂载 `/var/lib/traceguard-demo`，CVE 报告写到持久化 reports 卷。定义 `evaluator` profile/一次性服务，将 `/app/reports/competition-acceptance` 映射到 `./results`。

- [ ] **Step 2: 建立构建文件与非 root 运行用户**

Dockerfile 使用 `python:3.11-slim`，安装 `pyproject.toml` 声明依赖并复制筛选后源码；创建 uid/gid `10001`，为共享数据挂载点预设可写权限，默认用户为该非 root 账号。不要声明真实 key 的 `ARG` 或 `ENV`。`.dockerignore` 屏蔽 `.env*`、`.git`、数据库、cache、bytecode、助手配置与本地运行状态。

- [ ] **Step 3: 验证 Compose 解析**

Run: `docker compose -f /home/lt/traceguard-docker/compose.yaml config --quiet`
Expected: 退出码 0，端口绑定仅为 127.0.0.1，所有服务使用同一个镜像标签。

## Task 5: 编写中文评委 README

**Files:**
- Create: `/home/lt/traceguard-docker/README.md`

- [ ] **Step 1: 记录离线运行前提和一键启动流程**

README 说明 Docker Engine 与 Compose v2 前提、`docker load -i traceguard-evaluator.tar`、`docker compose up -d`、打开 `http://127.0.0.1:8766`、注册账户、MCP 地址 `http://127.0.0.1:8898/mcp/github`、离线验收命令 `docker compose --profile evaluator run --rm evaluator` 和停止命令 `docker compose down`。

- [ ] **Step 2: 准确解释自动演示和测试边界**

说明攻击流每五秒运行本地隔离模拟，使用真实 TraceGuard 决策逻辑并展示到前端；登录后 CVE 固定合成场景立即运行一次并每十秒随机运行；CVE 项目是合成输入的运行时评估，不是对真实受影响服务重新利用；mock MCP 工具是 dry-run；模型模式需要评委自行配置运行时 API 凭据，默认流程不需要 key。

- [ ] **Step 3: 检查 README 命令与环境变量无真实凭据**

Run: `rg -n 'sk-[A-Za-z0-9]{20,}|Bearer [A-Za-z0-9._-]{24,}|API_KEY=.*[^=]' /home/lt/traceguard-docker/README.md /home/lt/traceguard-docker/compose.yaml`
Expected: 无输出。

## Task 6: 构建、端到端验证并导出镜像

**Files:**
- Create: `/home/lt/traceguard-docker/manifest.sha256`
- Create: `/home/lt/traceguard-docker/traceguard-evaluator.tar`
- Runtime outputs: `/home/lt/traceguard-docker/results/**`

- [ ] **Step 1: 构建已标记镜像**

Run: `docker build -t traceguard-evaluator:2026-10-22 /home/lt/traceguard-docker`
Expected: 成功，运行用户不是 root，镜像环境内无 API key。

- [ ] **Step 2: 启动 Compose 并验证服务健康**

Run: `docker compose -f /home/lt/traceguard-docker/compose.yaml up -d --wait demo attack-stream mcp`
Expected: 三个服务运行；本机 `curl -fsS http://127.0.0.1:8766/login.html` 成功；MCP `initialize`、`tools/list` 与 `tools/call` 返回 JSON-RPC 且标记 `dry_run: true`。

- [ ] **Step 3: 验证无 key 自动攻击流写入共享数据库**

等待至少 12 秒，然后查询只读副本/测试 SQL，确认 `controlled_attack_runs` 至少新增 2 轮且受保护决策由 TraceGuard 产生；确认容器未继承宿主环境中任意 API key。

- [ ] **Step 4: 验证认证及自动 CVE 事件循环**

通过 HTTP 注册一个临时评委账户并保留 cookie；确认未登录时 `/api/demo/cve/run` 返回 401；对调度器使用 Node 假计时器验证登录成功后的立即触发和 10,000 ms 下一轮；使用同一登录 cookie 调用现有 CVE 路由两次，确认 `/api/demo/events` 中每个 CVE 事件都带有 trace 和 `evaluated_not_executed` 状态。页面资源断言确认启动点只位于受认证快照成功分支。

- [ ] **Step 5: 运行离线比赛验收并检查输出**

Run: `docker compose -f /home/lt/traceguard-docker/compose.yaml --profile evaluator run --rm evaluator`
Expected: 返回码与 `reports/competition-acceptance/acceptance.json` 的 `all_passed` 一致，报告写入交付目录 `results/`，运行时数据留在命名卷。

- [ ] **Step 6: 停止 Compose、导出镜像并生成交付校验和**

Run `docker compose down`，再执行 `docker save traceguard-evaluator:2026-10-22 -o /home/lt/traceguard-docker/traceguard-evaluator.tar`；为交付目录中 README、Compose、Dockerfile、源码副本、运行验收报告和镜像归档生成 `manifest.sha256`，清单本身除外。

Run: `docker load -i /home/lt/traceguard-docker/traceguard-evaluator.tar`
Expected: 成功加载 `traceguard-evaluator:2026-10-22`。

- [ ] **Step 7: 执行最终泄漏与完整性检查**

检查 Compose、镜像 Config.Env、build history、manifest 路径均不含用户 API key、`.env` 文件、运行数据库、`.git` 或 Codex/Claude Code 材料；保留 fixed fixtures 和合成 canary 样例。运行 `sha256sum -c manifest.sha256`。

## Self-Review

- 评委可加载镜像、启动网页与 mock MCP、运行离线验收：Task 4、Task 5、Task 6。
- 自动五秒攻击流、共享 SQLite 与前端显示：Task 4、Task 6。
- 登录后立即及每十秒随机 CVE：Task 3、Task 6。
- 不打包 key、运行数据库或助手材料：Task 1、Task 4、Task 5、Task 6。
- 默认认证绑定回环、容器监听需显式开关、宿主端口回环：Task 2、Task 4、Task 6。
- 无 TODO/TBD；各任务给出目标文件、具体行为与可运行验证命令。
