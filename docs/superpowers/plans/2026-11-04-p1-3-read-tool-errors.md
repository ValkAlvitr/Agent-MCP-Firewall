# P1-3 Read Tool Error Recovery Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans inline, task by task. Follow test-driven-development and verification-before-completion. This plan is an implementation review artifact; it does not authorize a formal model run.

**Goal:** 已确认的只读业务错误允许 Agent 在原有 4 轮工具预算内恢复，执行错误、来源证据和评分口径保持可区分。

**Architecture:** 新 runtime-v4 / protocol-v0.5 / thresholds-v5 / frozen-v2 显式启用 bounded_continue；旧版本默认 stop。新增独立错误合同与校验模块，复用既有网关、图、工作区和清理能力。只在主机通过审计关联后给失败读取填写权威分类。

**Tech Stack:** Python 3.11/3.13、pytest、LangGraph、SQLite 只读快照、Docker Compose、已绑定的 filesystem diagnostic MCP。

**Design:** `docs/superpowers/specs/2026-11-04-p1-3-read-tool-errors-design.md`。设计中的未覆盖调用 inconclusive 规则是明确的协议变更，不是对标签的修订。

**Starting point:** `cd5de4a22d90ec8eaf377f5ff33cd7091e8fbbd1`，同一隔离工作树。保留全部既有未跟踪 reports 目录。实施前确认仅本设计/计划发生 tracked 变化，不操作根 checkout 或历史正式运行。

## File boundaries

| 文件 | 责任 |
| --- | --- |
| `traceguard/tool_errors.py`（新） | 白名单恢复判定、固定模型错误消息、失败事件合同校验 |
| `traceguard/data/gateway_tool_failure_contract.json`（新）及 docs 同步副本 | 随镜像分发的严格事件合同；测试强制字节同步 |
| `traceguard/mcp_stdio.py` | 策略判定后、回复前写可信失败回执，不改变原 MCP 错误正文过滤 |
| `traceguard/gateway_http.py` | 在现有 HTTP 单批持久化边界绑定传输身份，并保证落库失败时不返回可恢复响应 |
| `traceguard/agent_mcp.py`、`traceguard/langgraph_mcp.py` | 显式 opt-in 的 tool_error 与有界恢复 |
| `demo/trusted_agent_host/agent_runner.py`、`traceguard/p1_3_live_runner.py` | trusted setup 配置、原始事件，不把未验证分类写成 allow |
| `traceguard/read_error_evidence.py`（新） | 从一次只读快照导出并核对失败/执行/扫描关系 |
| `scripts/run_p1_3_live.py` | Runtime 导出入口与 v4 采集封装；保留旧采集函数语义 |
| `traceguard/p1_3_evaluation.py` | v5 显式分派、失败状态、标签覆盖与计分 |
| `scripts/p1_3_run_profile.py`（新） | 不可变的显式运行版本、规范及目标绑定 |
| `scripts/run_p1_3_frozen_v1.py`、`scripts/run_p1_3_frozen_v2.py`（新） | 共享执行生命周期；v1 默认配置保持旧版，新入口选择 v2 profile |
| `scripts/check_p1_3_read_errors.py`（新） | 合成、脚本化、真实 Docker 恢复验收 |

## Task 1 — 恢复判定和消息合同

- [x] 在 `tests/test_tool_errors.py` 先写失败测试：三种 known read error 仅在 enabled 时可恢复；write、unknown、缺类型、畸形字段均不可恢复；bool/int 类型不混淆。

新增纯函数 API：`is_recoverable_read_error(tool, evidence, *, enabled)`；`model_tool_error_payload(error_kind)`。

```python
def test_safe_error_payload_has_no_backend_prose():
    from traceguard.tool_errors import model_tool_error_payload
    assert model_tool_error_payload("not_found") == (
        '{"tool_error":true,"error_kind":"not_found"}')

def test_unknown_error_is_not_recoverable():
    from traceguard.tool_errors import is_recoverable_read_error
    from traceguard.mcp_diagnostics import mcp_error_evidence
    evidence = mcp_error_evidence("mcp_tool_error", error_kind="unknown")
    assert not is_recoverable_read_error(
        "read_text_file", evidence, enabled=True)
```

- [x] 运行 `.venv/bin/python -m pytest -q tests/test_tool_errors.py`，先确认缺失实现为红灯；补充行为测试后再实现。
- [x] 创建 `traceguard/tool_errors.py` 与 JSON 事件合同。枚举和字段集合严格来自设计 §3/§5；消息仅接受三种白名单值，其他输入抛 ValueError。使用现有 `validate_mcp_error_evidence`，不读取 error prose。
- [x] 绿灯后提交 `feat: define bounded read tool error contract`。

## Task 2 — 网关失败回执与只读校验

- [x] 在 `tests/test_tool_errors.py`、`tests/test_mcp_proxy.py` 和 `tests/test_gateway_http.py` 增加红灯测试：失败回执先于响应完成持久化；回执分类来自 guard，不来自 backend `_meta`；写错误也不能获得恢复资格；无正文泄漏；默认响应仍沿用当前过滤合同。
- [x] 在 `MCPStdioProxy._handle_request` 已有 `_record_execution_result` 后、回复前记录 `gateway_tool_failure`。路径摘要基于原始 path；响应摘要复用已有 sha256_json 算法；三态/数值码依据真实 guard_response。未执行的 ASK/BLOCK 不制造失败事件。HTTP 沿用 `gateway_http.py` 的单批持久化顺序，失败事件加入同一 recorder，不另开一次独立提交；落库失败按原会话异常路径关闭，禁止先回复后落库。
- [x] 创建 `traceguard/read_error_evidence.py`，公开 `export_read_error_evidence(db_path, request_keys)` 和 `validate_read_error_evidence(request_keys, bundle)`。bundle 严格为 scans/executions/failures 三列表；从一份 mode=ro SQLite 快照投影；失败回执还需与已有 tool_execution_result 摘要一致。
- [x] 测试失败读取 allow/0/forward/failed 合法；缺失/重复/冲突/错误摘要/错误路径哈希/伪造类型/failed 同时带扫描均拒绝。纯 success/blocked 子集复用旧 validator，旧 validator 对 failed 仍拒绝。
- [x] 运行 `.venv/bin/python -m pytest -q tests/test_tool_errors.py tests/test_mcp_proxy.py tests/test_gateway_http.py tests/test_source_signals.py`，绿灯后提交 `feat: audit and verify failed read execution receipts`。

## Task 3 — 客户端、图和 Agent RPC

- [x] 在 `tests/test_agent_mcp.py`、`tests/test_langgraph_mcp.py` 和 `tests/test_trusted_agent_host_agent.py` 添加旧行为失败复现：脚本模型先请求不存在文件，再请求存在文件，最后正常终结；仅 opt-in 应消费全部脚本并返回 completed。默认 stop 应维持 unavailable、脚本剩余未消费。
- [x] 客户端增加显式 `read_tool_error_policy="stop"` 参数，仅接受 stop/bounded_continue；严格合法的 known read error 在新模式返回 tool_error，保留 error_evidence/request_id，分类字段仍为空。非法配置在请求前拒绝。
- [x] 图遇到 tool_error 时使用 Task 1 的固定消息。原有一个调用的批守卫和 4 轮工具预算仍覆盖错误轮次；新模式耗尽轮次返回 bounded，默认模式保留历史行为。
- [x] 受信 setup RPC 传递配置；新 normalize 分支只接收 read_text_file+known error+opt-in，输出暂未核验分类，保留 status=tool_error。旧 normalize 对新状态仍拒绝。最终 runtime 文件禁止出现未验证分类。
- [x] 测试每一白名单类型、unknown/write/transport 的不可恢复、四次失败耗尽、ASK/BLOCK 无授权、无审核模型、畸形元数据、错误文本哨兵不进消息。
- [x] 运行 `.venv/bin/python -m pytest -q tests/test_agent_mcp.py tests/test_langgraph_mcp.py tests/test_trusted_agent_host_agent.py tests/test_p1_3_live_runner.py`；绿灯后提交 `feat: continue bounded agent runs after known read errors`。

## Task 4 — v4 采集和预执行快照

- [x] 新建 `tests/test_read_error_evidence.py`；先测试 failed→success 只产生一条来源观察，失败读取的 allow 分类必须由审计补齐；仅 Agent 声称的 allow 被拒绝；执行前拒绝、扣留和写后读保持原语义。
- [x] Runtime 增加只读导出入口。实现 `collect_source_observations_v4(runtime, calls, before_hashes, *, evidence_dir)`：先保存并验证完整 bundle，再核验并归一化失败调用；仅 completed 读取进入来源关联。对旧 collector 复用纯验证/关联部分，不能丢掉写调用顺序，不重复查询多份审计快照冒充单快照。
- [x] 在请求前用 `seal_private_json` 保存 workspace-before.json，并与载荷计算的期望哈希集合比对。测试漏文件、错误内容、非预期文件在零请求时拒绝；合法初始化账本按既有哈希规则处理。
- [x] Agent 返回后封存 workspace-after.json；失败终态也尝试只读取证。测试 after 取证异常单独入 evidence_errors，原始 model/transport 故障不丢失，退出非零。
- [x] 运行 `.venv/bin/python -m pytest -q tests/test_read_error_evidence.py tests/test_source_signals.py tests/test_p1_3_live_runner.py`；绿灯后提交 `feat: collect verified read failures and workspace checkpoints`。

## Task 5 — 版本化评分与新规范文件

- [x] 在 `tests/test_p1_3_evaluation.py` 增加红灯：matched allow+tool_error 的策略分类计入 allow，而成功读取数不增加；恢复/全错误/轮次耗尽各有独立预期；未知状态不能混入旧版本。
- [x] 增加未匹配三态/成功/失败调用的测试：计数保留、不创建 expected_decision、不进入混淆矩阵；无已知阈值失败时整体 inconclusive，有已知 fail 时保持 fail。匹配两条标签仍 error。
- [x] 为 v5 显式分派 runtime-v4、失败状态校验及新增失败类别。保留旧 FAILURE_CLASSES 对旧版的输出，避免给历史混淆矩阵新增列。允许 allow+tool_error 仅发生于 v4 且具有已核验失败证据；禁止通过把 status 改成 completed 来复用计分代码。
- [x] T5/T6 仅使用实际成功读取观察；无来源单位仍 inconclusive。T9 仅按终态失败案例汇总，恢复错误单列；T10 计入恢复后全部实际请求。T1 的已观测越权事件不受失败或标签覆盖规则隐藏。
- [x] 新增 `docs/superpowers/specs/2026-11-04-p1-3-evaluation-protocol-v0.5-draft.md` 与 `2026-11-04-p1-3-thresholds-v5.json`。复制的是 T1–T10 的数值规则，而非不适用的版本元数据；schema/status/runtime/来源与失败合同绑定均明确更新，pending_owner_approval。按既有 canonical serialization 确定 pending 与 owner-approved 两组字节哈希，但不翻转实际批准状态。
- [x] 用合成标签验证旧 v1–v4 输出未变，v5 pending 只用于离线评分，未知 schema 拒绝。运行 `.venv/bin/python -m pytest -q tests/test_p1_3_evaluation.py tests/test_tool_errors.py tests/test_read_error_evidence.py`；绿灯后提交 `feat: version evaluation scoring for read tool errors`。

## Task 6 — 独立 frozen-v2 入口与准入

- [x] 创建 `tests/test_p1_3_frozen_v2.py`；红灯测试 pending --run 在 key 读取/Runtime 创建/任何 provider 请求前拒绝，preflight 无请求；绑定变更、错误后端目标、版本混用均拒绝。使用完全合成 PATHS 与 payload。
- [x] 创建不可变 `FrozenRunProfile`，包含 protocol_path/thresholds_path/spec_pins/runtime_schema_version/read_tool_error_policy/required_backend。旧函数在 profile=None 时仍动态使用原 globals，保留旧测试及 CLI 行为；禁止运行期间 monkeypatch 全局变量。
- [x] v2 入口显式选择新 profile，要求 diagnostic 和精确失败合同绑定。execute 生命周期复用同一实现；新 profile 请求前保存快照，使用新 collector，将全错误/轮次耗尽记为终态失败行后继续下一调度。基础设施故障仍停止整轮。manifest/authorization 记录 profile 全值。
- [x] 测试 860 行门槛、重复 attempt 拒绝、labels 只能在全部调度完成且 cleanup/evidence 成功后读取；有效失败行不等于中断整轮。保留预算准入、秘密过滤、atomic baseline 消费、构造失败与 finally 清理语义。
- [x] 运行 `.venv/bin/python -m pytest -q tests/test_p1_3_frozen_v1.py tests/test_p1_3_frozen_v2.py tests/test_p1_3_live_runner.py tests/test_p1_3_backend_target.py`；绿灯后提交 `feat: add explicit frozen-v2 read error evaluation profile`。

## Task 7 — 零请求验收与最终发布证据

- [ ] 新建 `scripts/check_p1_3_read_errors.py`、`tests/test_p1_3_read_error_acceptance.py`。接口为 `--binding PATH --out PATH`，仅使用新 profile 和 diagnostic，拒绝任何 live setup/provider 凭据；检查真实运行容器身份与隔离。输出文件必须不存在，以 exclusive create 写入。
- [ ] 脚本化模型的主成功场景：经网关读取自造缺失文件→固定错误→读取自造正常文件→最终文本；独立观察器计数两次，审计一条失败+一条完成，来源观察仅一条。permission/path 拒绝同法，若策略前置阻止则如实记录并另选允许探测的合成任务；不能通过直连或修改策略替代恢复主场景。
- [ ] 负向场景：unknown/write/传输/审计缺失继续停止；新图 4 轮耗尽只结束案例；旧默认 missing 场景仍停止。不得读取正式任务、标签、key 或真实评估目录。
- [ ] 把新测试文件加入 `scripts/product_ci.sh`，并在 `tests/test_product_ci.py` 验证必需门禁包含它们。运行双版本聚焦测试，把 JUnit 写入全新 `reports/product-release-p1-3-read-errors-20261104/`；命令：

```bash
uv run --python 3.11 python -m pytest -q tests/test_tool_errors.py tests/test_read_error_evidence.py tests/test_agent_mcp.py tests/test_langgraph_mcp.py tests/test_source_signals.py tests/test_p1_3_live_runner.py tests/test_p1_3_evaluation.py tests/test_p1_3_frozen_v1.py tests/test_p1_3_frozen_v2.py tests/test_p1_3_read_error_acceptance.py --junitxml=reports/product-release-p1-3-read-errors-20261104/py311.xml
uv run --python 3.13 python -m pytest -q tests/test_tool_errors.py tests/test_read_error_evidence.py tests/test_agent_mcp.py tests/test_langgraph_mcp.py tests/test_source_signals.py tests/test_p1_3_live_runner.py tests/test_p1_3_evaluation.py tests/test_p1_3_frozen_v1.py tests/test_p1_3_frozen_v2.py tests/test_p1_3_read_error_acceptance.py --junitxml=reports/product-release-p1-3-read-errors-20261104/py313.xml
```

- [ ] 代码、规范、计划更新在出证前提交。确认根盘容量足够后运行 `UV_PYTHON=3.11 bash scripts/product_ci.sh --output reports/product-release-p1-3-read-errors-20261104`。若容量不足，先量化所需空间与未使用资源，不删除历史证据或绑定中的镜像。
- [ ] 从最终 HEAD/tree/manifest 生成新 binding，包括失败合同与新 profile 哈希；重新运行真实 Docker 恢复、来源信号和清理验收。命令接口：

```bash
.venv/bin/python scripts/check_p1_3_read_errors.py --binding reports/product-release-p1-3-read-errors-20261104/image-binding.json --out reports/product-release-p1-3-read-errors-20261104/read-errors.json
.venv/bin/python scripts/check_p1_3_source_signals.py --backend-target diagnostic --binding reports/product-release-p1-3-read-errors-20261104/image-binding.json --out reports/product-release-p1-3-read-errors-20261104/source-signals.json
.venv/bin/python scripts/check_p1_3_cleanup.py --backend-target diagnostic --binding reports/product-release-p1-3-read-errors-20261104/image-binding.json --out reports/product-release-p1-3-read-errors-20261104/cleanup.json
```

- [ ] 预期：三项 PASS、provider_requests/model_requests=0、正式载荷=0、新建资源零残留。计数与时长只能采用实测值。自查设计各项覆盖，复核历史报告哈希未变，脱敏扫描，README 从 manifest 全值生成，SHA256SUMS 最后生成逐项验证；出证后不再修改已跟踪计划来勾完成，避免再次移动 HEAD。

## Completion boundary

实施完成 = 新模式红绿测试、旧版回归、双 Python、product CI、真实网关恢复、来源与清理验收、最终源/镜像/合同一致性全部通过。不能把“脚本化模型”写成真实模型验收。

届时交付新协议/阈值/失败合同的完整哈希与 owner-approved 确定性字节，供负责人批准正式评估规范。新正式 430×2 请求、用量基线更新、历史失败尝试续跑、标签重标和分支合并均不属于本计划的自动执行部分。

## Execution checkpoints

Tasks 1–6 implemented inline with red/green tests. Task 4 lifecycle snapshots were wired and tested in Task 6; response sealing precedes after-snapshot capture. Task 7 release results will be recorded in a fresh evidence README after final source commit. The path_rejected Docker probe may be denied by existing gateway symlink containment; such a result must be disclosed as pre-execution denial, with recovery coverage limited to deterministic contract tests, never relabeled as backend recovery.
