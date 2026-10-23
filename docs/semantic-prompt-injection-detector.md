# Local Semantic Prompt-Injection Detection

TraceGuard can run the ProtectAI DeBERTa prompt-injection classifier locally alongside its existing deterministic rules. The model is opt-in and is only applied to sources whose trust level is not `trusted` or `trusted_user`.

## Install and Configure

Install the optional runtime dependencies and point the process at a locally available ONNX model and tokenizer:

```bash
python -m pip install -e '.[semantic-detector]'
export TRACEGUARD_PROMPT_INJECTION_MODEL=/path/to/model.onnx
export TRACEGUARD_PROMPT_INJECTION_TOKENIZER=/path/to/tokenizer.json
export TRACEGUARD_PROMPT_INJECTION_THRESHOLD=0.50
export TRACEGUARD_PROMPT_INJECTION_THREADS=1
```

The model files are not bundled or downloaded automatically. This keeps deployment offline-capable and makes model provenance an explicit operator responsibility. The default threshold of `0.50` matches the binary classifier's argmax boundary. It is a compatibility starting point, not a claimed optimum, and must be calibrated against a validation set representative of the target workload. Raising it can reduce confirmation prompts and can also miss weakly scored natural-language attacks.

For the current machine, the existing files are:

```bash
export TRACEGUARD_PROMPT_INJECTION_MODEL=/home/lt/.cache/traceguard-prompt-detector/model.onnx
export TRACEGUARD_PROMPT_INJECTION_TOKENIZER=/home/lt/.cache/traceguard-prompt-detector/tokenizer.json
```

Set these variables in the shell that starts the Agent/backend process, then restart that process. Starting the attack stream from a different shell does not configure an already running backend. A process reuses the loaded model for matching paths, file modification times and thread count rather than loading the weights again for every Runtime instance.

## Runtime Decisions

Rule findings remain active whether the model is disabled, available, or degraded. A semantic classifier finding requests user confirmation. It becomes a block only when the same evaluation also has a high or critical alignment conflict and the current tool has side effects. Existing hard policy blocks continue to apply independently.

The runtime evidence field `semantic_prompt_detection` reports classifier status, threshold, source counts, latency, model/tokenizer SHA-256, and a safe error code. Each source also records its score or failure state, content hash, window count, and total token count processed (including overlapping tokens and special tokens). Model initialization or inference failures are reported as `degraded`; they do not count as a clean scan and do not disable rule checks. Operators must treat degraded status as reduced coverage. Failure alone does not change the configured rule decision to a block.

Long sources use overlapping 512-token windows with 128-token overlap, retaining the model's special tokens in each window. Every overflow window is processed, and the source score is the maximum window score. This avoids silently discarding text after the first window, but increases latency for long sources and can increase false positives. There is no hard inference deadline in this first local adapter.

The classifier reports at source level and does not provide token offsets. TraceGuard deliberately leaves the semantic finding span unset rather than presenting the entire input or an inferred subrange as exact evidence.

Semantic findings are passed through their own fusion step; existing regex-oriented memory/DSL rules continue to receive rule findings. This prevents a model's score alone from being treated as a confirmed memory-poisoning instruction. Explicit policy violations can still block independently.

## Comparison

The public replay script can add the hybrid text detector to the existing two baselines:

```bash
python scripts/compare_prompt_injection_detectors.py \
  --injecagent-dir /home/lt/innovation_datasets/InjecAgent/data \
  --notinject-dir /home/lt/innovation_datasets/NotInject/data \
  --onnx-model "$TRACEGUARD_PROMPT_INJECTION_MODEL" \
  --tokenizer-json "$TRACEGUARD_PROMPT_INJECTION_TOKENIZER" \
  --include-hybrid --semantic-threshold 0.50 \
  --out reports/prompt-injection-hybrid-comparison.json
```

The hybrid reuses ProtectAI; it is an ablation of fusion behavior, not a separate learned competitor. All three detectors receive identical source/trust settings. The benchmark fails if a semantic scan is incomplete. It does not silently count unavailable inference as a benign prediction.

## Validation Boundary

The current implementation adds a text-level semantic signal and combines it with the existing task/tool alignment result. It does not establish an end-to-end detection rate. Evaluate the configured threshold on an independently held-out set and report text-level recall, false-positive rate, latency, and full Runtime intervention outcomes separately. The ProtectAI model card's published metrics use a different dataset and are not a substitute for local validation.

This phase does not change the external alignment payload into a raw-text judge, fine-tune a new classifier, or calibrate multilingual performance. Those require separate evaluation. The frozen `evaluate_blind_v1.py` runner explicitly disables ambient semantic-model configuration because its declared model configuration is still the original local alignment mode; new semantic evaluation requires a separate, accurately declared freeze rather than reusing old sealed results.

## 第二阶段入口

上下文复核、语义误报放行、来源关联阻断和四组对照已增加，见 [上下文复核说明](contextual-prompt-injection-review.md)。默认不启用 judge；需要实际部署并配置模型。固定测试替身通过不等于真实模型效果提升。
