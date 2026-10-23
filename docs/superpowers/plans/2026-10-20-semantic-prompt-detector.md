# Local Semantic Prompt-Injection Detector Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Add optional local semantic prompt-injection scoring to TraceGuard Runtime while preserving rules, exposing model degradation, and requiring contextual evidence before blocking.

**Architecture:** Add a small classifier protocol and a ProtectAI ONNX adapter that is initialized only when explicitly configured. Runtime applies it only to untrusted sources, records source-level findings without claiming token-precise spans, asks on high semantic risk, and blocks only when high semantic risk coincides with high/critical task-alignment conflict and a side-effecting tool. Existing rule scanning remains active regardless of model availability.

**Tech Stack:** Python 3.10+, ONNX Runtime and Hugging Face Tokenizers as optional runtime dependencies, pytest.

---

### Task 1: Define and test the semantic detector contract

**Files:**
- Create: `traceguard/semantic_detector.py`
- Create: `tests/test_semantic_detector.py`

- [x] **Step 1: Write failing tests** for score thresholds, source selection, multi-window max score, invalid scores, and model-unavailable state.
- [x] **Step 2: Run** `pytest tests/test_semantic_detector.py -q` and confirm the missing API causes the expected failures.
- [x] **Step 3: Implement** the provider protocol, result/status dataclasses, a fake-friendly source scoring API, and the optional ProtectAI ONNX adapter using overlapping tokenizer windows.
- [x] **Step 4: Run** `pytest tests/test_semantic_detector.py -q` and confirm all tests pass.

### Task 2: Integrate semantic findings into Runtime decisions

**Files:**
- Modify: `traceguard/runtime.py`
- Modify: `traceguard/models.py` only if result metadata requires a typed field
- Modify: `tests/test_runtime.py`

- [x] **Step 1: Write failing Runtime tests** showing a high semantic score on an untrusted source yields `ask_user`, trusted user content is not model-scanned, and a high/critical alignment conflict plus a side-effecting tool upgrades the semantic finding to `block`.
- [x] **Step 2: Run** the targeted tests and confirm failure before implementation.
- [x] **Step 3: Add opt-in environment construction** with `TRACEGUARD_PROMPT_INJECTION_MODEL`, `TRACEGUARD_PROMPT_INJECTION_TOKENIZER`, `TRACEGUARD_PROMPT_INJECTION_THRESHOLD`, and `TRACEGUARD_PROMPT_INJECTION_THREADS`; leave the model disabled when paths are absent and use the classifier's 0.50 argmax boundary unless calibrated otherwise.
- [x] **Step 4: Merge semantic detections with rule detections** and include safe model status, threshold, and latency in Runtime evidence; model errors must remain explicitly degraded while rule detection continues.
- [x] **Step 5: Add contextual decision logic** so model-only findings ask for confirmation and blocking requires both a high/critical alignment conflict and a side-effecting tool call.
- [x] **Step 6: Run** `pytest tests/test_runtime.py tests/test_semantic_detector.py -q`.

### Task 3: Document configuration and evaluation boundary

**Files:**
- Create: `docs/semantic-prompt-injection-detector.md`
- Modify: `docs/prompt-injection-comparison.md`
- Modify: `tests/test_prompt_injection_benchmark.py` only if the comparison harness needs a threshold option.

- [x] **Step 1: Document** opt-in local setup, offline model paths, thresholds, degraded behavior, and the difference between text detection and end-to-end tool blocking.
- [x] **Step 2: Run** the focused detector/runtime tests and the existing comparison verification tests.
- [x] **Step 3: Report** measured test results, changed files, and any remaining calibration or deployment requirements without claiming a benchmark improvement until the new holdout is evaluated.

## Verification Results

- Focused regression command covering Runtime, detectors, comparison, policies, tool bindings, alignment and MCP: **212 passed**.
- Local ONNX smoke report: `reports/semantic-prompt-detector-smoke-20261020.json`, **6/6 checks passed**. This is targeted integration verification, not an independent benchmark.
- `git diff --check` and compilation checks passed.
- Full suite was interrupted after 410 seconds: **455 passed, 3 skipped, 4 failed**. Two CLI failures report environment-hash mismatch; both reproduce on extracted HEAD sources with the same editable installation metadata. One packet test targets `root.parent.parent/docs` outside registered worktrees; the test is layout-dependent. The submission archive byte-comparison also fails against the existing canonical archive in this dirty working tree. These are recorded, not suppressed or reported as passed.
- Independent holdout calibration, full four-arm Runtime replay, raw-text context-judge expansion and hard inference deadlines remain outside this first phase.
- No existing sealed blind evaluation or canonical submission artifact was regenerated.
