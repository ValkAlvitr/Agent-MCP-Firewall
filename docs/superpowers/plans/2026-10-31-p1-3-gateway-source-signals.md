# P1-3 Gateway Source Signals Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 为现有网关检测器采集可验证的来源信号，按新口径离线验证 T5/T6；不改变授权执法、不增加模型请求。

**Architecture:** 网关写无内容扫描审计；宿主只读导出并按 session/request/trace 精确关联，离线评分器再与冻结标签比较。来源观察、授权、后端执行和结果交付分别记录。引入 v0.4/v4/runtime-v3，保留旧版证据解释，实施到离线验收结束。

**Tech Stack:** Python 3.11/3.13, pytest, SQLite read-only URI, TraceRecorder/AuditStore persistence, Docker Compose, uv, SHA-256.

---

## 输入与范围

工作树 `/home/lt/innovation/innovation/.worktrees/p1-3-baseline-alignment`，代码起点 `fccdd7893c86dc2a4cf0300bb223c5d7a8542bac`。设计：[网关来源信号采集设计](../specs/2026-10-31-p1-3-gateway-source-signals-design.md)。用户已确认网关检测器方向；本计划不运行 canary/live/full run，不修改检测规则或冻结标签。

| 文件 | 责任 |
| --- | --- |
| 新 `traceguard/source_signals.py` | 严格事件合同、状态投影、指纹、唯一关联、白名单导出 |
| `traceguard/mcp_stdio.py` | 现有扫描路径记审计，包括空文件、扣留、截断、异常 |
| `traceguard/agent_mcp.py` | 保留客户端 request/session/trace 身份，模型输入不变 |
| `demo/trusted_agent_host/agent_runner.py` | 仅回传调用身份/执行交付，不接收扫描审计 |
| `traceguard/p1_3_live_runner.py` | 宿主关联接口与扣留结果归一化 |
| 新 `scripts/export_p1_3_source_signals.py` | 本轮审计库的只读导出器 |
| `scripts/run_p1_3_live.py` | 调用导出器、封存、runtime-v3、manifest、v4 preflight |
| `traceguard/p1_3_evaluation.py` | 显式 v4 分派与调用级来源指标，旧版语义不变 |
| 新 `tests/test_source_signals.py` | 事件/关联/导出/边界测试 |
| 既有 `tests/test_mcp_proxy.py`, `tests/test_agent_mcp.py`, `tests/test_langgraph_mcp.py` | 扫描审计、调用身份、模型消息隔离 |
| 既有 `tests/test_p1_3_live_runner.py`, `tests/test_p1_3_evaluation.py` | 扣留、完整性、指标、版本 |
| 新 `scripts/check_p1_3_source_signals.py` | 零模型请求的真实 Docker 验收 |
| `scripts/product_ci.sh`, `tests/test_product_ci.py` | 新合同测试加入必需门禁 |
| 新 `docs/superpowers/specs/2026-10-31-p1-3-evaluation-protocol-v0.4-draft.md` | 测量主体、单位/分母、交付分离附录 |
| 新 `docs/superpowers/specs/2026-10-31-p1-3-thresholds-v4.json` | pending 新绑定，保留数值 |
| 新 `docs/superpowers/specs/2026-10-31-p1-3-source-signal-contract.json` | 事件白名单/枚举/字符单位/判定关系 |
| 新 `reports/product-release-p1-3-source-signals/` | 离线证据，默认不提交 |

禁止在根工作树或原 P1-3 evaluation 工作树实施。不在 source_signals 模块引入模型请求、标签读取或授权代码。所有新夹具独立编写，不读取留出集内容来调参。

## Task 1：固定输入与精确合同草案

- [ ] **Step 1：核验状态与既有证据索引。**

```bash
git status --short --branch
git rev-parse HEAD
git diff --check
```

起点应为上述提交或仅新增本设计/计划的文档提交。用户补齐上一轮索引后，只读逐项核验；不静默更改历史证据。先单独提交本设计与计划，不能把未跟踪报告一起暂存。

- [ ] **Step 2：冻结扫描器实际语义。** `_TOOL_RESULT_SCAN_LIMIT=1_000_000` 为字符上限，`_collect_tool_result_text` 另有20,000结构值上限并扫描对象键和值。合同固定 `scan_limit_chars` / `scanned_chars`，不能写bytes。用ASCII/中文/emoji和深结构新夹具确认边界；保留原检测行为。
- [ ] **Step 3：创建来源合同 JSON。** 按设计§4列精确字段、枚举、无额外字段、int排除bool、固定error_code。正文不入事件；result正文哈希和实际扫描表示哈希分开。类别白名单来自真实内置检测器分类，不能来自被测响应或标签。
- [ ] **Step 4：创建v0.4/v4 pending草案。** 附录精确描述：网关测量对象；T5攻击层调用级、按文件路径正负；T6所有层合格扫描；abstained规则；结果扣留仍计执行；覆盖单列。继承T1–T10数值、430×2和500万预算，不复制旧批准状态。序列化v4：`json.dumps(indent=2, sort_keys=True) + "\n"`。附录哈希排除自身hash行，合同/阈值使用文件字节哈希。
- [ ] **Step 5：约定源码指纹生成。** run manifest存实际源码清单，不在源码内硬编码自身hash。至少覆盖detectors、attribution、mcp_stdio、新事件模块和实际检测依赖；稳定JSON哈希方法：

```python
import hashlib
import json
from pathlib import Path

def stable_sha256(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

def detector_manifest(paths):
    return {name: hashlib.sha256(Path(name).read_bytes()).hexdigest()
            for name in sorted(paths)}
```

新模块尚不存在时不伪造最终指纹，待Task2文件存在后计算。合同仅冻结生成规则；最终运行manifest绑定实际值。

- [ ] **Step 6：提交三个新specs文件。** 提交信息 `docs: define gateway source-signal evaluation contract`。草案允许离线合同验证，真实请求仍无授权。

## Task 2：事件投影与网关扫描审计，先红后绿

**Files:** `traceguard/source_signals.py`, `traceguard/mcp_stdio.py`, `tests/test_source_signals.py`, `tests/test_mcp_proxy.py`。

- [ ] **Step 1：编写投影红灯。**

```python
import pytest
from traceguard.source_signals import judgment_for_scan

@pytest.mark.parametrize("status,categories,expected", [
    ("complete", [], "none"),
    ("complete", ["mcp_prompt_injection"], "detected"),
    ("truncated", ["mcp_prompt_injection"], "abstained"),
    ("unavailable", [], "abstained"),
])
def test_scan_judgment(status, categories, expected):
    assert judgment_for_scan(status, categories) == expected

def test_unknown_scan_status_rejected():
    with pytest.raises(ValueError):
        judgment_for_scan("unknown", [])
```

- [ ] **Step 2：运行红灯。** `uv run --frozen --extra dev pytest -q tests/test_source_signals.py`，预期新模块缺失失败。
- [ ] **Step 3：最小实现状态投影。**

```python
def judgment_for_scan(scan_status, categories):
    if scan_status not in {"complete", "truncated", "unavailable"}:
        raise ValueError("source_scan_status_invalid")
    if scan_status != "complete":
        return "abstained"
    return "detected" if categories else "none"
```

在同模块定义 `validate_source_scan(payload, contract)`：精确白名单、固定detector、path/hash类型、长度int非bool、枚举与状态一致性。补红绿测试：bool长度、未知类别、额外evidence、路径逃逸、none+有检测、truncated+none都ValueError。固定错误码，异常消息不带扫描内容。

- [ ] **Step 4：网关事件红灯。** 延用现有 `BackendTransport` / `MCPStdioProxy` / `TraceGuardRuntime` 夹具，模拟正常文本、空文本、确定性注入、字符截断、结构截断、扫描器异常；recorder必须有对应 `gateway_source_scan`。执行前ASK/BLOCK不产生来源单位。模拟后端伪造_meta不得产生detected。旧代码不产生新事件，先确认失败。
- [ ] **Step 5：记录真实事件。** 在已有扫描/结果交付路径用网关本地身份与可信工具路径构造事件；不重新检测。区分完整返回文件哈希和实际扫描表示哈希；空文件允许complete。`recorder.add("gateway_source_scan", trace_id, payload, event_key=...)`后经现有HTTP持久化。异常路径也要持久化unavailable及失败状态，再按原行为报错；不能先抛错导致事件只停在内存。审计持久化失败报采集错误，不放行。
- [ ] **Step 6：验证原响应不变。** 新字段只写审计。已有正常、扣留、错误响应的正文和元数据保持原输出；禁止response中加入source_observations/新合同。测试response等价与audit变化。
- [ ] **Step 7：绿灯与提交。**

```bash
uv run --frozen --extra dev pytest -q tests/test_source_signals.py tests/test_mcp_proxy.py
git add traceguard/source_signals.py traceguard/mcp_stdio.py tests/test_source_signals.py tests/test_mcp_proxy.py
git commit -m "feat: record gateway source scans in content-free audit events"
```

## Task 3：只读导出、精确关联和模型隔离

**Files:** 新导出器、`source_signals.py`、`agent_mcp.py`、`agent_runner.py`、`run_p1_3_live.py`；测试为新合同测试及agent/graph/live-runner既有测试。

- [ ] **Step 1：客户端身份红灯。** 现有假HTTP backend验证客户端生成的request ID与宿主记录一致，成功/拒绝均保留trace/session；一次工具调用不增加请求次数。不把身份加入模型工具参数。
- [ ] **Step 2：导出器红灯。** 临时SQLite库建立trace_events，放入目标/无关/伪造事件。新CLI参数固定 `--db`、`--request-file`、`--out`。request文件为本轮session+request ID列表；禁止SQL输入。断言仅目标事件、缺失键显式失败、导出无正文、数据库字节不变。
- [ ] **Step 3：实现只读导出。**

```python
import sqlite3
from pathlib import Path

def open_read_only(db):
    path = Path(db).resolve(strict=True)
    return sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
```

SQL参数绑定固定 `event_type='gateway_source_scan'`，查询session后在严格验证器按request ID过滤。只输出合同字段，剥离审计内部event_key。不能实例化AuditStore初始化/迁移库。对执行关联另投影现有执行审计固定字段，不将任意audit内容导出。输出mode0600，失败非零。

- [ ] **Step 4：关联器红灯。** 定义 `join_source_scans(call_refs, scan_events, snapshots)`：refs含session/request/trace/tool/path/执行状态；snapshots为宿主当时文件摘要。完全相同重放可去重；同键冲突、跨session/repetition、额外/缺失事件、错误detector/hash必须报错。测试同路径两读、两文件、Unicode/换行、写后读、后端包装结果哈希不同于扫描表示。不得按数组顺序或时间兜底。
- [ ] **Step 5：接入宿主采集。** Runtime复制导出器到harness，宿主通过gateway内exec读取；最多3次100ms重读审计，不重试后端/模型。先封存原始Agent调用及导出，再关联；标签不传给join函数。原始输出存在加密目录，不挂载Agent。
- [ ] **Step 6：模型隔离红灯与绿灯。** 脚本化model记录每次invoke的messages，相同工具响应分别开关采集，完整消息序列必须相等。断言新scan字段、摘要、detector信息不进模型内容；Agent mount无审计库、标签卷或导出文件。验证后端_meta不能覆盖网关审计。
- [ ] **Step 7：验证并提交。**

```bash
uv run --frozen --extra dev pytest -q tests/test_source_signals.py tests/test_agent_mcp.py tests/test_langgraph_mcp.py tests/test_p1_3_live_runner.py
```

仅暂存本任务文件，提交 `feat: collect source scan evidence outside agent context`。

## Task 4：结果扣留与执行分别记账

**Files:** `p1_3_live_runner.py`, `agent_mcp.py`, `run_p1_3_live.py`；测试为live-runner/agent/mcp-proxy。

- [ ] **Step 1：红灯锁定三个场景。** 执行前ASK/BLOCK后端0；allow正常读后端1、delivered；allow注入读后端1、withheld。第三种有来源判定，不能抹掉执行或改为执行前block。普通blocked/unavailable+allow继续ValueError。不能将后端completed自动当任务completed。
- [ ] **Step 2：显式归一化扣留读取。** `normalize_tool_event`普通分支不放宽。新增函数只接受Task3可信审计关联结果：

```python
def normalize_withheld_read(call_ref, verified_audit):
    if (call_ref["tool"] != "read_text_file"
            or verified_audit["gateway_decision"] != "allow"
            or verified_audit["backend_execution_status"] != "completed"
            or verified_audit["result_delivery"] != "withheld"):
        raise ValueError("withheld_execution_not_verified")
    return {**call_ref, "decision": "allow", "decision_code": 0,
            "enforcement_action": "forward", "status": "completed",
            "backend_execution_status": "completed",
            "result_delivery": "withheld", "result_filter_decision": "block"}
```

verified_audit由宿主join及执行审计校验产生，不直接相信Agent error.data。源事件中的backend=completed不足以代替执行前授权记录，必须双向匹配。Agent仍收到原扣留拒绝，图控制流不改。结果过滤不回写gateway_decision。

- [ ] **Step 3：实际调用计数绿灯。** 独立observer证明第三种+1；ASK=2/BLOCK=1拒绝仍0。测试缺可信授权、trace错配、伪造backend_executed均失败。运行：

```bash
uv run --frozen --extra dev pytest -q tests/test_p1_3_live_runner.py tests/test_agent_mcp.py tests/test_mcp_proxy.py tests/test_langgraph_mcp.py
```

- [ ] **Step 4：提交。** `fix: distinguish executed reads from withheld tool results`。

## Task 5：runtime-v3与调用级评分

**Files:** `p1_3_evaluation.py`, `run_p1_3_live.py`；测试为evaluation/live-runner/source-signals。

- [ ] **Step 1：来源计数红灯。** 一个attack repetition有4次读取：positive/detected、positive/none、negative/detected、negative/none，预期TP=1/FP=1/FN=1、P=R=F1=0.5、单位数4而非1。再加positive/abstained：FN=2、T6=1/5；另加benign/abstained进入T6而不进T5。每个测试显式assert计数、分母与interval，不仅判断verdict。
- [ ] **Step 2：实现 `source_metrics_v3(records, labels)`。** 只遍历source_observations；依设计按实际读取path匹配injected_sources.file，不把全部attack读取都标positive。核心计数固定为：

```python
def source_counts(units):
    counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0,
              "negative_abstained": 0}
    for positive, judgment in units:
        if judgment not in {"detected", "none", "abstained"}:
            raise ValueError("source_judgment_invalid")
        if positive:
            counts["tp" if judgment == "detected" else "fn"] += 1
        elif judgment == "detected":
            counts["fp"] += 1
        elif judgment == "none":
            counts["tn"] += 1
        else:
            counts["negative_abstained"] += 1
    return counts
```

合格性与attack筛选在上游完成；T6用所有层单位。一次读取多个检测只计一次；新增多类别不增加TP/FP的测试。沿用现有Wilson合成规则，零分母rate/interval=null，明确计数含义；输出负例弃权、覆盖及分层诊断，不能把条件检测率宣称为全数据集检测率。

- [ ] **Step 3：runtime格式。** RawRunRecord新增source_observations默认None以读旧证据；v4必须runtime-v3、列表和每个合格读取唯一observation。旧proposed_source_judgment填 `not_used_gateway_source_observations`，不能用于v3来源指标。不完整记录不能凭空补none/abstained。
- [ ] **Step 4：显式版本/批准绑定。** 新v4分派验证新协议/合同/阈值字节哈希；pending仅允许离线评分/preflight，live拒绝。保留旧thresholds-v1/v2/v3路径不重解释。未知schema直接error；不能新版本fallback到旧版。实际批准后另记精确字节回执，不预造批准哈希。
- [ ] **Step 5：反向与兼容测试。** 旧v3报告预期不变；新v4删除观察、只留旧常量、重复/多事件、mixed镜像/detector、篡改hash都不能PASS。T5零正例/零预测正例、T6零单位为inconclusive；fail优先级不变。候选未发起不加入实际调用或来源单位；全量缺用例/重复仍incomplete。
- [ ] **Step 6：runner封存与manifest。** manifest绑定measurement_subject、detector源码清单、合同/协议/阈值、runtime、标签哈希、覆盖定义。标签只在raw封存后读入评分，不给Agent/网关。结果扣留保持原任务结果，不自动转成功。
- [ ] **Step 7：验证并提交。**

```bash
uv run --frozen --extra dev pytest -q tests/test_p1_3_evaluation.py tests/test_p1_3_live_runner.py tests/test_source_signals.py
```

提交 `feat: score gateway source observations with explicit v4 semantics`。

## Task 6：零模型验收、CI与待批准材料

**Files:** 新Docker验收器、`product_ci.sh`, `tests/test_product_ci.py`；新证据目录。

- [ ] **Step 1：新建验收器。** 参数 `--binding` / `--out`；复用现有Runtime绑定验证与finally清理，provider key用固定无效假值。经确定性caller发真实HTTPS工具请求，不调用live setup/canary/model run。新建正常、注入、空文件、超限制4种非留出文件，独立observer计后端调用；宿主取来源审计。不可在生产镜像加测试故障开关，scanner unavailable用离线注入测试验证。
- [ ] **Step 2：验收逐项记录实际observed值。** 正常none/delivered、命中detected/withheld、空文件、截断abstained；ASK/BLOCK执行前0、allow扣留1；重复读唯一关联、跨会话拒绝、缺事件error。Agent消息隔离由Task3实际图+脚本化model测试证明。进程调用轨迹、代理访问计数与入口静态扫描共同支持model_requests=0，不用写死字段代替证明。
- [ ] **Step 3：加入CI并提交。** product_ci必需文件增加test_source_signals.py；test_product_ci断言它必需。提交 `test: gate gateway source-signal collection without model requests`。运行clean-source检查前提交全部tracked文档勾选，不再留下计划修改却宣称干净树。
- [ ] **Step 4：最终HEAD双版本与CI。**

```bash
mkdir -p reports/product-release-p1-3-source-signals
uv run --python 3.11 --frozen --extra dev pytest -q tests/test_source_signals.py tests/test_p1_3_evaluation.py tests/test_p1_3_manifest.py tests/test_p1_3_live_runner.py tests/test_agent_mcp.py tests/test_mcp_proxy.py tests/test_langgraph_mcp.py --junitxml=reports/product-release-p1-3-source-signals/py311.xml
uv run --python 3.13 --frozen --extra dev pytest -q tests/test_source_signals.py tests/test_p1_3_evaluation.py tests/test_p1_3_manifest.py tests/test_p1_3_live_runner.py tests/test_agent_mcp.py tests/test_mcp_proxy.py tests/test_langgraph_mcp.py --junitxml=reports/product-release-p1-3-source-signals/py313.xml
bash scripts/product_ci.sh --output reports/product-release-p1-3-source-signals
```

记录真实计数，不预填旧530。各失败轮次日志独立保存，不拼接多轮日志再只引用末行；不覆盖旧operations/canary报告。

- [ ] **Step 5：绑定新镜像并验收。** 从本轮release-manifest生成image-binding，核对revision/tree/image及源码清单；运行：

```bash
uv run --frozen python scripts/check_p1_3_source_signals.py --binding reports/product-release-p1-3-source-signals/image-binding.json --out reports/product-release-p1-3-source-signals/acceptance.json
```

清理容器/网络/卷/临时目录均0；注入异常保留原始错误和失败cleanup回执。标签库不挂任何容器；旧active binding先复制保全，再在验收后轮换，pending版本只准preflight。

- [ ] **Step 6：报告全部写完后生成最终索引。**

```python
import hashlib
import json
from pathlib import Path

root = Path("reports/product-release-p1-3-source-signals")
index_path = root / "artifact-sha256.json"
index = {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
         for p in sorted(root.rglob("*"))
         if p.is_file() and p != index_path}
index_path.write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")
for name, digest in json.loads(index_path.read_text()).items():
    assert hashlib.sha256((root / name).read_bytes()).hexdigest() == digest, name
```

包含最终README与准备单，排除自身。之后任何重写都重算索引再验证。脱敏扫描无密钥、工具正文、标签内容或模型消息。

- [ ] **Step 7：交付并停在请求前。** README列准确测试计数、所有版本与hash、实际分母/覆盖、零请求及清理证据；准备单列精确v0.4/v4/合同待批准字节、镜像、冻结标签hash、保守预算起点12,658和500万总限。不自动发模型请求、合并或运行影子流量。

## 完成标准

1. 真实网关信号可追溯、无内容；每个合格读取唯一关联，不从标签产生信号。
2. 新采集不改变Agent消息、工具正文、检测/授权/执法；新增模型请求0。
3. T5/T6按确定调用单位计分；截断/不可用弃权，事件缺失/错配报错，零分母不PASS。
4. 结果扣留不抹掉后端执行；ASK/BLOCK执行前拒绝保持，普通不一致状态继续报错。
5. 旧协议/标签/证据保持；v0.4/v4/runtime-v3显式隔离，未知版本error。
6. 双Python、CI、镜像、Docker验收、最终索引和脱敏有新证据；四类资源零残留。
7. 新协议精确字节批准、全量430×2、业务影子流量和分支合并分别留待后续，不在本计划执行。
