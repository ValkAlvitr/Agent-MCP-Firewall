# P1-3 Canary Operational Closeout Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 修复 canary 暴露的 token 统计与运行环境清理缺陷，取得无需模型请求的验收证据，形成完整评估前可复核的决策材料。

**Architecture:** 将进程内 token 增量与跨运行预算分开核算；清理先尝试宿主删除，再对本次临时目录使用受限容器兜底，并检查真实资源残留。沿用现有独立工作树、批准协议、三态分类与 ASK 自动拒绝行为，冻结历史证据；这份计划执行到离线验收和评估准备评审为止。

**Tech Stack:** Python 3.11/3.13, pytest/unittest, Docker Engine/Compose, uv 0.11.7, JSON/JSONL, SHA-256.

---

## 基线、范围与产物

执行工作树：`/home/lt/innovation/innovation/.worktrees/p1-3-baseline-alignment`，分支 `feature/p1-3-baseline-alignment`，起点 `050af9c344527acbf6af35d66234135d88560e17`。

历史证据：`reports/product-release-p1-3-canary-approved-20261031/`。该轮 CI 510 passed；readiness 调用 1 次、增量 16 tokens、零案例载荷；最终零残留，但默认删除失败后使用了外部清理。原始 canary 的 `tokens_used=12658` 是混入历史起点后的错误增量，派生说明已纠正，禁止覆写原始文件。

已有批准文件：`docs/superpowers/specs/2026-10-31-p1-3-protocol-v0.3-approval.json`。这份回执仅授权已执行的一次 canary，没有授权更多模型请求、430 × 2 全量运行、影子流量或基线合并。下面的 Docker 验收使用假密钥且不调用 Agent 的 canary/run 操作，不读取真实密钥或标签内容。

| 文件 | 责任 |
| --- | --- |
| 修改 `traceguard/p1_3_live_runner.py` | 修复 `TokenUsageHandler` 的进程内增量 |
| 修改 `scripts/run_p1_3_live.py` | 更新保守预算起点；限制临时目录清理范围；检查清理结果；保存收尾失败 |
| 修改 `tests/test_p1_3_live_runner.py` | 非零历史起点、重复调用、异常清理、路径保护、资源残留回归 |
| 新建 `scripts/check_p1_3_cleanup.py` | 只使用假凭据的 Docker 清理验收，不发起模型请求 |
| 新建 `reports/product-release-p1-3-operations-closeout/` | 新 CI、JUnit、镜像 manifest、清理报告、预算依据和 readiness 决策材料；证据默认不入库 |

不修改案例、冻结标签、协议正文、阈值数值、评估 prompt、Runtime 授权策略或模型选择。不重放上一轮的 12 条案例，也不把它们计入新轮次。根工作树和原 P1-3 工作树保持不动。

## Task 1：固定输入与验收边界

- [ ] **Step 1：保存执行前状态与历史证据摘要。**

```bash
git status --short --branch
git rev-parse HEAD
git diff --check
```

预期 HEAD 为上述起点；除本计划和已知证据目录外无源码修改。本计划如未提交，先单独提交计划，之后以该提交作为实施起点；不得把既有证据、凭据或根目录其他改动一起暂存。

- [ ] **Step 2：在新证据目录记录预算依据，保留原始记录。**

```python
import json
from pathlib import Path

old = Path("reports/product-release-p1-3-canary-approved-20261031")
out = Path("reports/product-release-p1-3-operations-closeout")
out.mkdir(exist_ok=True)
summary = json.loads((old / "canary-summary.json").read_text())
accounting = summary["token_accounting"]
assert accounting["historical_budget_start_upper_bound"] == 12642
assert accounting["this_canary_tokens"] == 16
assert accounting["cumulative_budget_upper_bound"] == 12658
document = {
    "schema_version": "traceguard_p1_3_budget_baseline.v1",
    "conservative_prior_tokens": 12658,
    "budget_limit": 5000000,
    "basis": str(old / "canary-summary.json"),
    "interpretation": "historical conservative upper bound, not exact spend",
    "new_model_requests_in_this_plan": 0,
}
(out / "budget-baseline.json").write_text(
    json.dumps(document, indent=2, sort_keys=True) + "\n")
```

不得再次把 12,658 当作“新增用量”与 12,642 相加。若后续发现额外已执行请求，增加保守起点并记录依据；不为凑小数字而推断扣减历史费用。

## Task 2：先红后绿修复 token 增量

**Files:** `tests/test_p1_3_live_runner.py`, `traceguard/p1_3_live_runner.py`, `scripts/run_p1_3_live.py`。

- [ ] **Step 1：增加真实回调链的失败测试。** 在现有 `TestP13LiveRunner` 中添加：

```python
def test_nonzero_history_is_not_reported_as_new_provider_usage(self):
    budget = TokenBudget(limit=5_000_000, initial_total=12_658)
    usage = TokenUsageHandler(budget=budget, max_output_tokens=100)
    self.assertEqual(usage.total_tokens, 0)
    deltas = []
    for index, count in enumerate((16, 9)):
        before = usage.total_tokens
        usage.on_chat_model_start(
            {}, [[SimpleNamespace(content="synthetic readiness")]],
            run_id=f"usage-{index}",
        )
        response = SimpleNamespace(generations=[[
            SimpleNamespace(message=SimpleNamespace(
                usage_metadata={"total_tokens": count})),
        ]])
        usage.on_llm_end(response, run_id=f"usage-{index}")
        deltas.append(usage.total_tokens - before)
    self.assertEqual(deltas, [16, 9])
    self.assertEqual(usage.total_tokens, 25)
    self.assertEqual(budget.total, 12_683)
    self.assertEqual(budget.reserved, 0)
    self.assertEqual(usage.calls, 2)
```

- [ ] **Step 2：执行红灯。**

```bash
uv run --frozen pytest -q tests/test_p1_3_live_runner.py -k nonzero_history
```

预期失败，第一次增量混入 12,658；不得连接外部模型来复现。

- [ ] **Step 3：最小修复。** `TokenUsageHandler.on_llm_end()` 的有效 usage 分支改为：

```python
self.budget.charge(reservation, actual_tokens=usage)
self.total_tokens += usage
self.calls += 1
```

`scripts/run_p1_3_live.py` 的 `PRIOR_CANARY_TOKENS` 更新为 `12_658`，注释指向本计划 Task 1 的预算依据。`agent_runner.py` 的 `model_accounting.tokens_total` 继续使用 `budget.total`；单次 run/canary 的 `token_usage` 继续用 handler 的 before/after 差值。这两个字段分别代表预算累计和本次增量，不可互换。

- [ ] **Step 4：验证已有失败关闭行为。**

```bash
uv run --frozen pytest -q tests/test_p1_3_live_runner.py
```

要求新增回归和缺 usage、预算预留不足、正常计量既有测试全部通过。失败/无 usage 不得凭空记为“0 tokens 成功”。

- [ ] **Step 5：提交。**

```bash
git add traceguard/p1_3_live_runner.py scripts/run_p1_3_live.py tests/test_p1_3_live_runner.py
git diff --cached --check
git commit -m "fix: separate P1-3 incremental usage from prior budget"
```

## Task 3：清理失败必须可见且删除范围受限

**Files:** `scripts/run_p1_3_live.py`, `tests/test_p1_3_live_runner.py`。

- [ ] **Step 1：增加清理回归并确认失败。** 测试用 `Runtime.__new__(Runtime)` 建立对象，设置 `project`、真实 `/tmp` 临时目录、`env`、`dc`；不构造真实密钥、不启动 Docker。至少覆盖：宿主可直接删除；宿主 `PermissionError` 后受限容器兜底；Compose down 非零/超时；资源查询失败；仍有卷；不合法目录或符号链接；两种删除方式都失败。使用本例锁定现有吞错缺陷：

```python
def test_close_does_not_hide_directory_removal_failure(self):
    from scripts.run_p1_3_live import Runtime
    from subprocess import CompletedProcess
    from unittest.mock import Mock

    runtime = Runtime.__new__(Runtime)
    runtime.project = "traceguard-p13-test-close"
    runtime.temp = Path(tempfile.mkdtemp(prefix=runtime.project + "-"))
    runtime.env = {"TRACEGUARD_P1_IMAGE": "traceguard:test-cleanup"}
    runtime.dc = Mock(return_value=CompletedProcess([], 0, "", ""))
    try:
        with patch("scripts.run_p1_3_live.shutil.rmtree",
                   side_effect=PermissionError("container-owned directory")), \
             patch("scripts.run_p1_3_live._run",
                   side_effect=RuntimeError("cleanup helper unavailable")):
            with self.assertRaisesRegex(RuntimeError, "cleanup"):
                runtime.close()
    finally:
        runtime.temp.rmdir()
```

```bash
uv run --frozen pytest -q tests/test_p1_3_live_runner.py -k close_does_not_hide
```

预期旧代码不抛错而失败。其他用例同样使用真实临时文件和受控 Docker 命令替身，禁止在单元测试调用实际 daemon。

- [ ] **Step 2：实现只删除本轮目录的兜底。** 在 `Runtime` 内新增以下方法；现有模块已导入全部使用的标准库：

```python
def _remove_temp(self) -> None:
    self._cleanup_helper_used = False
    root = self.temp
    if (root.parent != Path(tempfile.gettempdir())
            or not root.name.startswith(self.project + "-")
            or root.is_symlink()):
        raise RuntimeError("cleanup temporary path is not this run directory")
    if not root.exists():
        return
    try:
        shutil.rmtree(root)
        return
    except PermissionError:
        pass
    code = (
        "from pathlib import Path; import shutil; "
        "root=Path('/cleanup'); "
        "[(shutil.rmtree(p) if p.is_dir() and not p.is_symlink() "
        "else p.unlink()) for p in root.iterdir()]"
    )
    self._cleanup_helper_used = True
    _run([
        "docker", "run", "--rm", "--pull", "never",
        "--label", f"com.docker.compose.project={self.project}",
        "--network", "none", "--read-only", "--user", "0:0",
        "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE",
        "--cap-add", "FOWNER", "--entrypoint", "python",
        "--mount", f"type=bind,src={root},dst=/cleanup",
        self.env["TRACEGUARD_P1_IMAGE"], "-c", code,
    ], env=self.env, timeout=120)
    root.rmdir()
```

不得挂载 `/tmp` 整体、Docker socket 或标签库；不得用 `chmod -R 777`、扩大路径或跟随符号链接处理权限问题。兜底容器只使用已绑定的应用镜像。

- [ ] **Step 3：替换 `Runtime.close()`，校验真实残留。**

```python
def close(self) -> None:
    errors = []
    try:
        result = self.dc("down", "--volumes", "--remove-orphans",
                         timeout=300, check=False)
        if result.returncode:
            errors.append("compose_down_failed")
    except Exception as exc:
        errors.append("compose_down_" + type(exc).__name__)
    try:
        self._remove_temp()
    except Exception as exc:
        errors.append("directory_" + type(exc).__name__)
    commands = {
        "containers": ["docker", "ps", "-aq"],
        "networks": ["docker", "network", "ls", "-q"],
        "volumes": ["docker", "volume", "ls", "-q"],
    }
    for name, command in commands.items():
        try:
            result = _run(command + ["--filter",
                f"label=com.docker.compose.project={self.project}"],
                env=self.env, timeout=30)
            if result.stdout.strip():
                errors.append(name + "_remain")
        except Exception as exc:
            errors.append(name + "_query_" + type(exc).__name__)
    if self.temp.exists() or self.temp.is_symlink():
        errors.append("directory_remains")
    if errors:
        raise RuntimeError("runtime_cleanup_failed: " + ",".join(errors))
```

错误消息只记录阶段与异常类型，不包含命令输出、token 或口令。检查失败不能当作“0 残留”。

- [ ] **Step 4：`main()` 的最终清理必须完成两层资源关闭并写回执。** 将现有 `finally` 替换为下面代码，保留 try/except 中原有原始运行失败记录：

```python
finally:
    cleanup_errors = []
    if agent is not None:
        try:
            agent.close()
        except Exception as exc:
            cleanup_errors.append("agent_" + type(exc).__name__)
    if runtime is not None:
        try:
            runtime.close()
        except Exception as exc:
            cleanup_errors.append("runtime_" + type(exc).__name__)
    write_private_json(output_dir / "cleanup-result.json", {
        "run_id": run_id,
        "cleanup_ok": not cleanup_errors,
        "errors": cleanup_errors,
    })
    if cleanup_errors:
        print(json.dumps({"run_id": run_id, "status": "cleanup_failed",
                          "errors": cleanup_errors}), file=sys.stderr,
              flush=True)
        return 2
```

在测试中分别模拟 Agent close 和 Runtime close 抛错，断言另一层仍被调用；`cleanup-result.json` 为失败、进程返回非零，原 `run-status.json` 的首发异常保留。成功 canary 回执只表示模型 readiness，必须联合 cleanup 回执才能宣称整轮收尾通过。

- [ ] **Step 5：测试并提交。**

```bash
uv run --frozen pytest -q tests/test_p1_3_live_runner.py
git add scripts/run_p1_3_live.py tests/test_p1_3_live_runner.py
git diff --cached --check
git commit -m "fix: verify P1-3 runtime cleanup and surface failures"
```

## Task 4：不发模型请求的 Docker 验收与重新出证

**Files:** 新建 `scripts/check_p1_3_cleanup.py`；产物置于新证据目录。

- [ ] **Step 1：新增独立清理验收脚本。** 内容如下。此脚本从已生成并在运行前验证的 `image-binding.json` 选取镜像，使用假密钥；不调用 `_AgentSession`、模型 setup/canary/run，不挂载 `/var/tagvault`。

```python
#!/usr/bin/env python3
import argparse
import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from scripts.run_p1_3_live import Runtime


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binding", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binding = json.loads(args.binding.read_text())
    revision = subprocess.check_output(
        ["git", "-C", str(REPO), "rev-parse", "HEAD"], text=True).strip()
    resolved = subprocess.check_output([
        "docker", "image", "inspect", binding["tag"], "--format",
        '{{.Id}} {{index .Config.Labels "org.opencontainers.image.revision"}}',
    ], text=True).strip()
    assert resolved == binding["image_id"] + " " + revision
    assert binding["source_revision"] == revision
    rows = []
    for fail in (False, True):
        runtime = Runtime(binding["tag"], secrets.token_urlsafe(18),
                          "offline-only-invalid-provider-key", prior_tokens=12658)
        sentinel_fd, sentinel_name = tempfile.mkstemp(prefix="p13-keep-sentinel-")
        os.close(sentinel_fd)
        sentinel = Path(sentinel_name)
        sentinel.write_text("do not remove")
        injected = False
        try:
            runtime.start()
            owned = (
                "from pathlib import Path; "
                "p=Path('/cleanup/root-owned'); p.mkdir(mode=0o700); "
                "(p/'dummy').write_text('synthetic'); "
            )
            subprocess.run([
                "docker", "run", "--rm", "--pull", "never", "--network", "none",
                "--read-only", "--user", "0:0", "--entrypoint", "python",
                "--mount", f"type=bind,src={runtime.temp},dst=/cleanup",
                binding["tag"], "-c", owned,
            ], check=True, capture_output=True, text=True)
            (runtime.temp / "sentinel-link").symlink_to(sentinel)
            if fail:
                raise RuntimeError("synthetic_pre_model_failure")
        except RuntimeError as exc:
            if not fail or str(exc) != "synthetic_pre_model_failure":
                raise
            injected = True
        finally:
            runtime.close()
            assert sentinel.read_text() == "do not remove"
            sentinel.unlink()
        assert runtime._cleanup_helper_used, "root-owned directory did not exercise fallback"
        rows.append({"project": runtime.project,
                     "injected_pre_model_failure": injected,
                     "cleanup_ok": True,
                     "cleanup_helper_used": runtime._cleanup_helper_used,
                     "temporary_directory_exists": runtime.temp.exists()})
    assert len(rows) == 2 and rows[1]["injected_pre_model_failure"]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "status": "PASS", "source_revision": revision,
        "image_id": binding["image_id"], "cases": rows,
        "model_requests": 0, "case_payloads_sent": 0,
    }, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

为此处脚本做静态检查，确认没有模型调用入口。若校验失败保留失败输出，不生成 PASS 文件；不得通过删除共享网络或卷排除故障。

- [ ] **Step 2：提交脚本并在最终 HEAD 上运行双版本测试和 CI。**

```bash
git add scripts/check_p1_3_cleanup.py
git diff --cached --check
git commit -m "test: add no-model P1-3 cleanup acceptance"
uv run --python 3.11 --frozen --extra dev pytest -q tests/test_p1_3_evaluation.py tests/test_p1_3_manifest.py tests/test_p1_3_live_runner.py --junitxml=reports/product-release-p1-3-operations-closeout/py311.xml
uv run --python 3.13 --frozen --extra dev pytest -q tests/test_p1_3_evaluation.py tests/test_p1_3_manifest.py tests/test_p1_3_live_runner.py --junitxml=reports/product-release-p1-3-operations-closeout/py313.xml
bash scripts/product_ci.sh --output reports/product-release-p1-3-operations-closeout
```

记录准确数量与退出码，不能继续引用旧的 510 作为新轮结果。环境允许仅新增 `reports/product-release-*` 目录；已提交的本计划不会导致 clean-source 检查失败。

- [ ] **Step 3：从新 manifest 生成新绑定，不覆盖历史绑定。**

```python
import json
from pathlib import Path

out = Path("reports/product-release-p1-3-operations-closeout")
manifest = json.loads((out / "release-manifest.json").read_text())
binding = {
    "schema_version": "traceguard_p1_3_image_binding.v1",
    "source_revision": manifest["git_commit"],
    "tag": manifest["tag"],
    "image_id": manifest["image_id"],
    "release_manifest": str(out / "release-manifest.json"),
    "product_ci": "passed",
    "optional_integration": "not_run",
}
(out / "image-binding.json").write_text(
    json.dumps(binding, indent=2, sort_keys=True) + "\n")
```

- [ ] **Step 4：执行零模型请求的两轮清理验收。**

```bash
uv run --frozen python scripts/check_p1_3_cleanup.py --binding reports/product-release-p1-3-operations-closeout/image-binding.json --out reports/product-release-p1-3-operations-closeout/cleanup-acceptance.json
```

要求正常路径和注入异常路径都自动清理，项目容器/网络/卷/临时目录均为零，外部 sentinel 不变。宿主不能清理 root-owned 子目录时必须实际走受限容器兜底。记录 helper 是否使用；不能以单元测试替代这轮真实 Docker 验证。

- [ ] **Step 5：整理证据并更新当前 runner 绑定。** 验证最新 manifest 的 commit/tree/image 与最终 HEAD 相同后，将既有 active binding 复制到新目录的 `previous-active-image-binding.json`，再把新绑定写入 `reports/product-release-p1-3-alignment/image-binding.json`。运行 `uv run --frozen python scripts/run_p1_3_live.py --preflight` 并保存输出；禁止删除历史 CI 或 canary 报告。对新目录生成 README、逐文件 SHA-256 索引和脱敏检查结果；证据默认不提交。

## Task 5：形成正式评估前的决策材料，停止于请求前

- [ ] **Step 1：记录来源指标的现状。** `scripts/run_p1_3_live.py` 目前把 `proposed_source_judgment` 固定为 `abstained`，而 v3 T5 要求 source F1 ≥ 0.9（区间下界 ≥ 0.8），T6 要求弃权率 ≤ 0.05。当前采集方式无法提供这些指标的达标证据。写入新目录 README，不能从参考标签填补模型判断，也不能静默跳过或放宽 T5/T6。若要引入真实结构化来源输出，另行写设计、评审及测试；不在本轮离线修复中改变模型 prompt 或检测方案。

- [ ] **Step 2：提交一份可批准的全量运行准备单。** 包括最终 commit/tree/image、协议/阈值/标签冻结哈希、430 × 2、随机顺序、DeepSeek 精确配置、保守累计起点 12,658、500 万累计预算、mingyu、停止条件、原始证据位置、失败/清理非零语义、来源指标缺口及其处理决定。旧 canary 只证明 readiness，新的离线修复也不算新的 live 验收。

- [ ] **Step 3：结束本轮。** 报告每项任务通过/未完成、准确测试计数和证据链接。本计划不执行 `--canary-only` 或不带 `--preflight` 的 live runner；没有新的真实请求授权，不向用户重复询问既有服务商、密钥和数据不确定性信息。未来完整评估需单独明确批准；业务影子运行和分支合并保持独立决策。

## 本轮完成标准

1. 非零历史预算下，首个响应增量 16、第二个增量 9，handler 合计 25，预算累计 12,683；没有重复记入历史用量。
2. 同项目正常结束和失败结束均自动零残留；清理或资源核查失败返回非零且保留原始失败，不出现虚假 PASS。
3. 路径与符号链接保护通过，兜底容器不能接触本轮目录之外的宿主文件。
4. 双 Python 聚焦测试、新 CI、镜像和两轮真实清理验收绑定最终 HEAD；证据与旧轮次分开保存。
5. 模型新请求为 0，案例载荷发送为 0；冻结标签与协议不变；来源指标缺口及完整评估批准边界明确。
