# 防御链路页面

启动认证演示服务：

```bash
bash demo/run_authenticated_demo.sh
```

登录后运行攻击流（默认模型模式，需要项目原有的 LiteLLM 配置）：

```bash
python demo/run_attack_stream.py --rounds 1 --count 1
```

在“安全态势 → 实时决策时间线”点击已评估的攻击条目，再点击“查看完整链路”。左侧一级菜单“防御链路”会显示选中的同一次攻击。

页面包含：

1. 触发源、多源注入识别结果、来源信任级别、Token 区间、tokenizer 和证据摘要。
2. 本次用户意图、Agent 计划及语义对齐结果。
3. 真实审计节点构成的攻击路径 DAG；支持缩放、拖动、重置、点击查看节点详情。
4. 按审计时间排列的时序链路图与逐条记录。
5. 全部已记录的工具调用、参数、Agent / MCP 归属及实际保存的返回。
6. 尝试目标与有明确记录的实际影响，覆盖本地文件、网络目标、Git 仓库和凭据路径。
7. 基于本次决策及证据范围的研判结论。

页面章节按钮可以快速定位 DAG、时序图和结论；窄屏下图形可在各自容器内横向滚动。轮询新攻击不会替换当前选中的事件；同一轮重复出现的同类攻击按 Trace 分别展示。

## 证据边界

- 数据来自选中攻击记录的 `evidence.trace`，使用现有认证接口 `/api/controlled-attacks`；不借用能力演示页或离线验收数据。
- 被阻断的调用显示“阻断前未执行 / 无真实返回”。MCP 的阻断审计节点不作为真实工具返回。
- 有真实返回时展示审计保存的内容；若只保存摘要或脱敏结构，页面明确说明，不还原缺失正文。
- Agent、子 Agent 或 MCP 中转节点只展示实际记录。`agent-hook`、`agent-sdk` 表示入口标签，不证明经过了真实 MCP 代理。
- 新运行的模型模式 / 受控回放记录会在演示采集入口保留实际用户请求、攻击来源正文、Agent 计划及命中证据，标记“演示可读证据 · 凭据已过滤”。密码、认证头、API Key 等凭据及其文本回显仍显示为 `[REDACTED]`。此展示副本不会参与工具执行判定；普通运行时审计继续使用原有脱敏规则。
- 已经整段脱敏的历史记录无法从数据库还原。重新运行上述攻击流，再从安全态势选择新条目查看。
- 文本未被凭据过滤改变时，页面按原始 Unicode 字符区间高亮命中片段，且限定在对应 Trace 与来源内。过滤改变文本后不直接套用原始坐标，保留下方坐标说明。Token 区间属于记录指定的 tokenizer，不等同于模型 BPE Token。
- 参数中的文件、URL、仓库和凭据路径属于尝试目标。放行和后端计数不证明操作成功；没有明确影响证据时标记未记录。
- 缺失 Trace、决策不完整、因果边含环或边端点缺失会明确提示；不生成补造的完整链路。历史模拟模式记录可能不包含 Trace。

## 验证

```bash
node --test tests/frontend/test_defense_chain.test.js
node --check demo/defense-chain.js
node --check demo/traceguard-demo.js
python -m unittest tests.test_readable_attack_trace tests.test_audit_redaction tests.test_attack_stream tests.test_demo_auth tests.test_security_boundaries
```
