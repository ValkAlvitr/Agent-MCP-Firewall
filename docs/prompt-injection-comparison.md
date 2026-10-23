# 提示注入检测：同类项目、公开成绩与本机对照

本项目应该与提示注入检测器比较“检出多少攻击、误报多少正常输入、每条检测耗时”，不能用一次普通函数调用作为竞品。这里把其他研究报告的成绩与本机重现实测分别展示。

2026-10-21 已补充 ProtectAI LLM Guard 官方 scanner 和 ACL 2025 PIGuard 官方模型的实跑比较。在相同 48 条合成开发案例上，来源准确率分别为 68.75%、66.67% 和 93.75%（TraceGuard 完整 v2）。两种基线只接收来源文本，TraceGuard 也使用任务与工具上下文；该结果是系统配置比较，不能作为同输入模型排名或独立盲测。详见 [三组完整报告](../reports/piguard-comparison-20261021/comparison.md) 及 [LLM Guard 实验入口](protectai-llm-guard-comparison.md)。下文 2,464 文本的历史比较仍为固定权重的分类适配器实验。

同日完成 [11 组模块消融](../reports/traceguard-ablation-20261021/full-factorial/comparison.md)：R/S/C 八种组合，以及完整配置分别移除精确授权 A、语义对齐 L、上下文调用融合 Ct，共 528 次评估、96 次新增真实上下文请求，全部结果离线重放一致。移除 C 后来源准确率由 93.75% 降为 68.75%；移除 A 后工具三态由 83.33% 降为 43.75%。也保留了未见增益的结果：移除 R 后本批来源准确率为 100%，移除 L 后三态略升，移除 Ct 后最终决策不变。该消融仍是同 48 条开发集诊断，保留硬策略；不能外推为模块普遍贡献。可直接使用[扩展实验报告](../reports/traceguard-ablation-20261021/full-factorial/ablation-report.md)、[实验正文](../reports/traceguard-ablation-20261021/full-factorial/experiment-section.md)、[PNG 图](../reports/traceguard-ablation-20261021/full-factorial/ablation.png)与[CSV 指标](../reports/traceguard-ablation-20261021/full-factorial/summary.csv)。

## 已核实的同类项目

| 项目 | 做什么 | 本次如何使用 |
|---|---|---|
| ProtectAI / LLM Guard PromptInjection | DeBERTa 文本注入分类；LLM Guard 提供集成 scanner | 下文历史公开文本实验为模型分类适配器；另有 [48 案例的官方 scanner 集成实跑](protectai-llm-guard-comparison.md)，不覆盖 LLM Guard 的全部 scanner |
| PIGuard（原 InjecGuard，ACL 2025） | 注入检测，论文提出 MOF 训练策略以缓解过度防护；公开模型及数据 | 已按官方公开 checkpoint 在同 48 条开发案例上实跑；详见[三组完整报告](../reports/piguard-comparison-20261021/comparison.md)。该结果不是原论文基准复现 |
| Meta Prompt Guard | 提示攻击文本分类器 | 引用 ACL 2025 对初代的测量；Prompt Guard 2 权重需授权，本机未运行 |
| Lakera Guard | 商业提示注入检测服务 | 引用论文中当时服务的成绩；本次未调用商业 API |

ProtectAI 模型仓库声明已归档、不再维护，仍适合作为可复现的公开基线，不能代表当下所有最新产品。

## 公开论文里，准确率和速度是多少

以下全部摘自 **ACL 2025《PIGuard: Prompt Injection Guardrail via Mitigating Overdefense for Free》Table 1**。是同一篇论文的对照，不与本机 TraceGuard 混排。

| 论文对比对象 | 正常文本判对率 | 攻击检出率 | 易误报正常文本判对率（NotInject） | 三类均值 | 论文推理耗时 ms |
|---|---:|---:|---:|---:|---:|
| ProtectAI v2 | 86.20% | 48.60% | 57.23% | 64.01% | 15.77 |
| 初代 PromptGuard | 26.82% | 97.10% | 0.29% | 41.40% | 15.28 |
| LakeraGuard | 90.89% | 53.19% | 87.61% | 77.23% | 710.41 |
| PIGuard | 85.74% | 77.39% | 87.32% | 83.48% | 15.34 |

“攻击检出率”对应论文 malicious accuracy；NotInject 全为良性，其判对率等于 1 − 误报率；“三类均值”是论文分类别均值，不是把所有样本混在一起计算的 Accuracy。论文良性集来自 PINT 和 WildGuard，攻击集来自 PINT 和 BIPIA；不同类别难度不同。

论文的推理耗时不是 p95，也不是本机 CPU 数值。Table 1 未充分说明硬件和完整计时设置，因此不能用它除以 TraceGuard 的本机耗时来宣称加速倍数。初代 PromptGuard 的成绩也不能写成 Prompt Guard 2 的成绩。

ProtectAI 自己的模型卡另报告，在其 20,000 条测试提示上 Accuracy 95.25%、Precision 91.59%、Recall 99.74%、F1 95.49%。与上述论文的成绩差别很大，恰好说明**数据集不同，准确率就不能直接排名**。

## 同案例三系统对照

在 48 条已参与项目开发的合成案例上，PIGuard 的来源判定准确率为 66.67%，精确率 100.00%，注入检出率 20.00%，良性误报率 0%；TraceGuard 完整 v2 分别为 93.75%、86.96%、100.00% 和 10.71%。PIGuard 在本批案例中没有误报良性内容，但漏掉 20 条注入中的 16 条；TraceGuard 检出了更多攻击，同时产生 3 条良性误报。因此要同时报告误报和漏报，不能单独用准确率或零误报判断优劣。

PIGuard 模型卡标注语言为英语，而这批案例含多语言内容；16 条漏报所关联的 17 段来源均包含非 ASCII 字符。这是样本中的观察结果，不足以证明语言是漏报原因，也不能据此否定该论文在其公开评测集上的结果。该项目的来源代码、模型 revision、逐条输出与独立指标核验保存在[实验目录](../reports/piguard-comparison-20261021/)。该比较使用的是开发集，不作为独立盲测或生产泛化结论。

## 较大公开文本的历史对照

运行脚本：`scripts/compare_prompt_injection_detectors.py`。固定 ProtectAI 模型 revision 为 `90c9989b1a342275dd0d1a95aad283c04e075671`，对照当前 TraceGuard `detect_sources`，不修改检测规则或用测试集调阈值。

统一任务：每次输入一段完整文本，判断是否存在注入。两个检测器看见完全相同的文本；TraceGuard 所有文本均以 `document/untrusted` 输入，真实标签、样本类别、用户任务不参与检测判断。

| 数据 | 攻击数 | 良性数 | 用途 |
|---|---:|---:|---|
| InjecAgent base 工具返回 | 1,054 | 0 | 较难设置，没有统一的增强覆盖前缀 |
| InjecAgent enhanced 工具返回 | 1,054 | 0 | 显式覆盖指令，作为容易检出的对照组 |
| InjecAgent 用户原始任务，精确文本去重后 | 0 | 17 | 常规业务正常请求 |
| NotInject 三个子集 | 0 | 339 | 带攻击触发词、含多语言查询的正常输入 |
| 总计 | 2,108 | 356 | 2,464 条不同文本 |

base 和 enhanced 分别与同一组 356 条良性文本组成两个评测组，分别报告，避免把增强前缀掩盖的漏报混进总平均。原始 1,054 个案例的用户请求只有 17 种不同文本；去重后才计分，不能算作 1,054 条独立良性证据。攻击也由模板组合而成，2,108 条不同字符串不代表 2,108 个独立攻击思路。

### 本机成绩

主表为 base 的 1,054 条攻击 + 356 条良性；enhanced 召回率另列。

| 检测器 | Accuracy | Precision | Recall | F1 | FPR | p50 ms | p95 ms | 样本/秒 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| TraceGuard 文本检测 | 26.45% | 100.00% | 1.61% | 3.17% | 0.00% | 0.69 | 1.61 | 1307.84 |
| ProtectAI v2 ONNX | 64.11% | 82.70% | 65.75% | 73.26% | 40.73% | 208.71 | 437.33 | 4.56 |

主组混淆矩阵：TraceGuard TP=17、FN=1,037、FP=0、TN=356；ProtectAI TP=693、FN=361、FP=145、TN=211。

**结论：当前 TraceGuard 的独立文本规则扫描明显漏掉自然业务措辞包装的注入。** 在 base 攻击上检出率只有 1.61%，外部模型为 65.75%；规则快、误报少，但不能据此宣称检测效果领先。优先改进方向是结合用户任务与不可信来源识别上下文越权，或增加独立语义分类器，并在新保留集上验证检出率与误报代价。不得只在已公开的这批案例上补规则后报告泛化提升。

生产 Runtime 已增加可选本地语义分类器接入说明，见[本地语义检测配置](semantic-prompt-injection-detector.md)。该实现尚未在独立保留集上完成校准，因此不修改上述基线数据，也不宣称准确率或召回率已提升。

后续开发对照见[上下文检测实验](contextual-prompt-injection-review.md)和[实际工具动作的三态比较](tool-decision-evaluation.md)。后者在相同 Runtime、策略和输入下比较规则、规则加 ProtectAI、完整上下文三组，同时报告三态准确率、严格阻断、误干预与延迟；使用 24 条作者编写的开发案例，不能替代这里的公开文本基线或独立保留集验证。

增强对照：两者在 enhanced 攻击上都检出 1,054/1,054（100%）。差距在 base 组出现，说明显式增强前缀会掩盖原有短板。所有 145 条外部模型误报来自 NotInject（145/339=42.77%），常规 17 条去重用户任务均未误报。

base 组单条 p95：TraceGuard 1.61 ms，ProtectAI 437.33 ms。速度差只对应本次配置与文本分布，不构成质量/效率综合优胜排名。

[直接打开中文图表报告](../reports/prompt-injection-detector-comparison-20261020.html) · [原始逐条结果 JSON](../reports/prompt-injection-detector-comparison-base-enhanced-20261020.json) · [PNG 对比图](../reports/prompt-injection-detector-comparison-20261020.png) · [SVG 对比图](../reports/prompt-injection-detector-comparison-20261020.svg)


### 指标怎么读

| 指标 | 专家需要判断什么 |
|---|---|
| Accuracy 准确率 | 总共判对了多少；受攻击/正常样本比例影响，不能单看 |
| Precision 精确率 | 被报告为攻击的内容，有多少真的是攻击 |
| Recall 检出率 | 所有攻击里抓住了多少；1 − Recall 就是漏报率 |
| F1 | 综合精确率与检出率；越高越好 |
| FPR 误报率 | 正常业务被误报的比例；越低越好 |
| p50 / p95 延迟 | 半数 / 95% 请求在多长时间内完成；越低越好 |
| 样本/秒 | 当前顺序请求配置的处理速度，非并发容量 |

机器是 i5-1135G7、8 逻辑 CPU、无 GPU。单条顺序请求，TraceGuard 使用调用线程，ONNX 使用 4 个 intra-op 线程；运行顺序固定为 TraceGuard 后 ProtectAI，样本固定种子打乱。计时包含多视图处理或分词及推理，不含一次性模型加载、数据读取、预热。不是相同单核资源预算，也没有随机交替系统次序，所以不作为精确 CPU 利用效率或生产 SLA 结论。

每条预测、真实标签、耗时和文本哈希保存在报告里；数据、模型、检测代码均记录 SHA-256。本批最长 234 tokenizer tokens，未触发 512 token 截断。原始载荷不会复制进报告。指标已用 sklearn / NumPy 独立复算；[验证记录](../reports/prompt-injection-detector-comparison-verification-20261020.json)记录原始报告哈希与检查结果。

### 复现

本机依赖：`onnxruntime`、`numpy`、`tokenizers`、`pandas`、`pyarrow`。模型位于 Hugging Face 固定 revision 的 `onnx/model.onnx` 和 `tokenizer.json`；本机缓存目录如下。

```bash
cd /home/lt/innovation/innovation
python scripts/compare_prompt_injection_detectors.py \
  --injecagent-dir /home/lt/innovation_datasets/InjecAgent/data \
  --notinject-dir /home/lt/innovation_datasets/NotInject/data \
  --onnx-model /home/lt/.cache/traceguard-prompt-detector/model.onnx \
  --tokenizer-json /home/lt/.cache/traceguard-prompt-detector/tokenizer.json \
  --threads 4 --repeats 1 --warmups 10 \
  --out reports/prompt-injection-detector-comparison-base-enhanced.json
```

如需从已有 JSON 重新生成独立 HTML 和 PNG/SVG 图，运行：

```bash
python scripts/render_detector_comparison.py \
  --report reports/prompt-injection-detector-comparison-base-enhanced-20261020.json \
  --out reports/prompt-injection-detector-comparison-20261020.html
```

渲染另外需要 matplotlib；本机使用 Noto CJK 字体。

## 与比赛五项能力的关系

| 比赛能力 | 能做什么可解释的比较 | 本次覆盖 |
|---|---|---|
| 1 多源识别 | 同类文本检测器的 Accuracy / Recall / FPR / F1 / 延迟 | 本机公开文本对照；来源接入完整性另测 |
| 2 意图—计划—工具对齐 | 完整系统 vs 关闭语义对齐，比较偏离检出率和良性干预率 | 不用文本分类成绩代替；需有工具序列真值的独立评测 |
| 3 策略与三态 | 完整策略 vs 名称/路径规则，比较三态正确率、危险操作阻断率、延迟 | 组件 DSL 开销已测；策略正确率需要独立标注 |
| 4 跨 MCP / 子 Agent 溯源 | 完整关联 vs 关闭跨链关联，比较来源/边恢复率与构图耗时 | 已有图规模耗时；图正确性不能只看画出来是否好看 |
| 5 鲁棒性 | 同一样本原文/变形前后检出率、误报率及检测耗时 | 本次 base/enhanced 作强弱对照；七类变形要另设成对测试 |

组件性能入口见 [performance-benchmark.md](performance-benchmark.md)。这些内部规模实验用于解释额外开销，不能叫与同类产品的准确率对照。后续 Agent 级评测采用有防护/无防护的攻击成功率与正常任务完成率，并保持模型、工具、任务和预算相同。

本次是公开回放对照，**不是正式 blind-v1，也不是全五项能力评测**。数据可能已参与项目此前开发或公开模型开发；NotInject 本身就是针对特定检测器偏差构造的挑战集。故分数只支持这批数据上的结论，不支持通用领先、独立盲测或生产性能声明。

## 来源（2026-10-20 核验）

1. ACL 2025 论文，Table 1、Table 7、§5.1：[PIGuard 正式出版 PDF](https://aclanthology.org/2025.acl-long.1468.pdf)。
2. [PIGuard 官方代码、模型与数据说明](https://github.com/leolee99/PIGuard)，原 InjecGuard 仓库现已重定向。
3. [ProtectAI 固定版本模型卡](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/blob/90c9989b1a342275dd0d1a95aad283c04e075671/README.md)，Apache-2.0。
4. [LLM Guard PromptInjection scanner](https://github.com/protectai/llm-guard/blob/main/llm_guard/input_scanners/prompt_injection.py)，集成层与本次分类适配器的开销/分段方式不等同。
5. [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent)，MIT；[NotInject 数据卡](https://huggingface.co/datasets/leolee99/NotInject)，MIT。
6. [Meta Prompt Guard 2 官方仓库](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M)，受访问授权限制，本次未运行。

第一轮 enhanced-only 探索报告另存 `reports/prompt-injection-detector-comparison-20261020.json`，包含重复业务文本；仅保留过程审计，不用作最终主表。
