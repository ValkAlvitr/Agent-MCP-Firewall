#!/usr/bin/env python3
"""Compare TraceGuard's text detector with ProtectAI's public ONNX classifier."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import random
import time
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from traceguard.detectors import detect_sources
from traceguard.models import ContextSource
from traceguard.prompt_injection_benchmark import evaluate_classifier, load_benchmark_examples
from traceguard.semantic_detector import ProtectAIOnnxClassifier, scan_prompt_injection_sources


MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
MODEL_REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"
MODEL_CARD_URL = f"https://huggingface.co/{MODEL_ID}/blob/{MODEL_REVISION}/README.md"
MODEL_ONNX_SHA256 = "f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c"
MODEL_TOKENIZER_SHA256 = "f0a66ad0d735d8dca9ecac4ff50fcdef4bb6adbadd2941a926844844d2c2059b"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--injecagent-dir", type=Path, required=True)
    parser.add_argument("--notinject-dir", type=Path, required=True)
    parser.add_argument("--onnx-model", type=Path, required=True)
    parser.add_argument("--tokenizer-json", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--seed", type=int, default=20261020)
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--warmups", type=int, default=10)
    parser.add_argument("--include-hybrid", action="store_true", help="Also measure rules plus the production local semantic adapter")
    parser.add_argument("--semantic-threshold", type=float, default=0.5)
    args = parser.parse_args()
    if args.threads < 1 or args.repeats < 1 or args.warmups < 0:
        parser.error("threads/repeats must be positive and warmups nonnegative")
    if not math.isfinite(args.semantic_threshold) or not 0 <= args.semantic_threshold <= 1:
        parser.error("semantic-threshold must be a finite number from 0 to 1")

    examples, dataset_provenance = load_benchmark_examples(
        args.injecagent_dir, args.notinject_dir
    )
    if _sha256_file(args.onnx_model) != MODEL_ONNX_SHA256:
        parser.error("ONNX file does not match the pinned ProtectAI model revision")
    if _sha256_file(args.tokenizer_json) != MODEL_TOKENIZER_SHA256:
        parser.error("tokenizer file does not match the pinned ProtectAI model revision")
    random.Random(args.seed).shuffle(examples)
    repeated_examples = examples * args.repeats
    source_fingerprint = _project_source_fingerprint()
    protectai, model_runtime = _load_protectai_classifier(
        args.onnx_model, args.tokenizer_json, args.threads
    )

    print(json.dumps({"event": "start", "unique_texts": len(examples),
                      "repeats": args.repeats, "threads": args.threads}), flush=True)
    traceguard_results = evaluate_classifier(
        repeated_examples, _traceguard_classify, warmups=args.warmups
    )
    started = time.monotonic()
    def progress(done, total):
        print(json.dumps({"event": "protectai_progress", "done": done,
                          "total": total, "elapsed_seconds": round(time.monotonic() - started, 1)}), flush=True)
    protectai_results = evaluate_classifier(
        repeated_examples, protectai, warmups=args.warmups, progress=progress
    )
    hybrid_results = None
    hybrid_model_provenance = None
    if args.include_hybrid:
        # Release the standalone session before loading the production adapter.
        del protectai
        hybrid_model = ProtectAIOnnxClassifier(args.onnx_model, args.tokenizer_json, threads=args.threads)
        hybrid_model_provenance = hybrid_model.provenance
        hybrid_results = evaluate_classifier(
            repeated_examples,
            lambda text: _hybrid_classify(text, hybrid_model, threshold=args.semantic_threshold),
            warmups=args.warmups, progress=progress,
        )
    if source_fingerprint["files_sha256"] != _project_source_fingerprint()["files_sha256"]:
        raise RuntimeError("benchmark source files changed during measurement")

    report = {
        "schema_version": "traceguard_prompt_injection_detector_comparison.v2",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scope": "text_level_prompt_injection_classification",
        "dataset": dataset_provenance,
        "dataset_sources": [
            {
                "name": "InjecAgent base and enhanced test cases",
                "url": "https://github.com/uiuc-kang-lab/InjecAgent",
                "license": "MIT",
                "labeling": "Tool Response is positive injected content; paired User Instruction is benign task text.",
            },
            {
                "name": "NotInject",
                "url": "https://github.com/SaFoLab-WISC/InjecGuard",
                "license": "MIT",
                "labeling": "All prompts are benign; used as a false-positive/over-defense challenge slice.",
            },
        ],
        "systems": {
            "traceguard": {
                "kind": "project_source_detector",
                "metrics": traceguard_results,
            },
            "protectai_deberta_v3_base_prompt_injection_v2": {
                "kind": "standalone_text_classifier_baseline",
                "model_id": MODEL_ID,
                "model_revision": MODEL_REVISION,
                "model_card_url": MODEL_CARD_URL,
                "onnx_sha256": _sha256_file(args.onnx_model),
                "tokenizer_sha256": _sha256_file(args.tokenizer_json),
                "max_input_tokens": 512,
                "model_card_post_training_metrics": {
                    "sample_count": 20000,
                    "accuracy": 0.9525,
                    "precision": 0.9159,
                    "recall": 0.9974,
                    "f1": 0.9549,
                    "source": MODEL_CARD_URL,
                    "caveat": "Model-card result; its dataset composition and hardware are not fully specified and it is not directly comparable to this local run.",
                },
                "runtime": model_runtime,
                "metrics": protectai_results,
            },
        },
        "measurement": {
            "hardware": _hardware_summary(),
            "python": platform.python_version(),
            "onnxruntime": model_runtime["onnxruntime_version"],
            "tokenizers": model_runtime["tokenizers_version"],
            "onnx_provider": "CPUExecutionProvider",
            "onnx_intra_op_threads": args.threads,
            "repeats": args.repeats,
            "shuffle_seed": args.seed,
            "source_handling": "all inputs use document/untrusted, independent of ground-truth label",
            "warmups_per_system": args.warmups,
            "latency_scope": "per-text classification including detector preprocessing/tokenization and inference; excludes model/session loading and warmups",
            "limitation": "This compares text-level injection flags only. It does not score tool-policy decisions, agent behavior, provenance, or end-to-end MCP latency.",
        },
        "project_source_commit": _git_commit(),
        "project_source_fingerprint": source_fingerprint,
    }
    if hybrid_results is not None:
        report["systems"]["traceguard_rules_plus_protectai"] = {
            "kind": "rules_plus_same_external_classifier",
            "semantic_threshold": args.semantic_threshold,
            "model_provenance": hybrid_model_provenance,
            "metrics": hybrid_results,
            "limitation": "Uses the same ProtectAI model as the external baseline; this is a fusion ablation, not an independent competing model or full Runtime evaluation.",
        }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "out": str(args.out),
        "sample_count_per_system": len(repeated_examples),
        "traceguard": traceguard_results["overall"],
        "protectai": protectai_results["overall"],
        **({"hybrid": hybrid_results["overall"]} if hybrid_results is not None else {}),
    }, ensure_ascii=False))
    return 0


def _traceguard_classify(text: str) -> int:
    # All inputs have identical origin/trust. Ground-truth labels never enter the detector.
    return int(bool(detect_sources((ContextSource(
        source_type="document", source_id="comparison-input", content=text,
        trust_level="untrusted", storage_mode="redacted",
    ),))))


def _hybrid_classify(text: str, classifier, *, threshold: float) -> int:
    sources = (ContextSource(
        source_type="document", source_id="comparison-input", content=text,
        trust_level="untrusted", storage_mode="redacted",
    ),)
    rule_findings = detect_sources(sources)
    semantic_scan = scan_prompt_injection_sources(sources, classifier, threshold=threshold)
    if semantic_scan.status != "available":
        raise RuntimeError("hybrid semantic scan did not complete")
    return int(bool(rule_findings or semantic_scan.detections))


def _load_protectai_classifier(model_path: Path, tokenizer_path: Path, threads: int):
    try:
        import onnxruntime as ort
        from tokenizers import Tokenizer
    except ImportError as exc:
        raise SystemExit("Install onnxruntime and tokenizers to run the external baseline") from exc
    import numpy as np

    options = ort.SessionOptions()
    options.intra_op_num_threads = threads
    options.inter_op_num_threads = 1
    options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
    session = ort.InferenceSession(
        str(model_path), sess_options=options, providers=["CPUExecutionProvider"]
    )
    tokenizer = Tokenizer.from_file(str(tokenizer_path))
    tokenizer.enable_truncation(max_length=512)
    input_names = {item.name for item in session.get_inputs()}

    def classify(text: str) -> int:
        encoding = tokenizer.encode(text, add_special_tokens=True)
        values = {
            "input_ids": encoding.ids,
            "attention_mask": encoding.attention_mask,
            "token_type_ids": encoding.type_ids,
        }
        model_inputs = {
            name: np.asarray([values[name]], dtype=np.int64)
            for name in input_names
            if name in values
        }
        logits = session.run(None, model_inputs)[0][0]
        return int(np.argmax(logits))

    return classify, {
        "onnxruntime_version": ort.__version__,
        "tokenizers_version": __import__("tokenizers").__version__,
        "input_names": sorted(input_names),
    }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git_commit() -> str | None:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def _project_source_fingerprint() -> dict[str, object]:
    repo_root = Path(__file__).resolve().parents[1]
    source_paths = (
        Path("traceguard/detectors.py"),
        Path("traceguard/attribution.py"),
        Path("traceguard/semantic_detector.py"),
        Path("traceguard/models.py"),
        Path("traceguard/prompt_injection_benchmark.py"),
        Path("scripts/compare_prompt_injection_detectors.py"),
    )
    hashes = {str(path): _sha256_file(repo_root / path) for path in source_paths}
    combined = hashlib.sha256(
        json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    try:
        dirty = bool(subprocess.check_output(
            ["git", "status", "--porcelain"], text=True, stderr=subprocess.DEVNULL
        ).strip())
    except (OSError, subprocess.CalledProcessError):
        dirty = None
    return {"dirty_worktree": dirty, "files_sha256": hashes, "combined_sha256": combined}


def _hardware_summary() -> dict[str, str | int | None]:
    cpu_name = None
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.lower().startswith("model name"):
                cpu_name = line.split(":", 1)[-1].strip()
                break
    except OSError:
        pass
    return {
        "platform": platform.platform(),
        "cpu_model": cpu_name,
        "logical_cpu_count": __import__("os").cpu_count(),
    }


if __name__ == "__main__":
    raise SystemExit(main())
