from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence


@dataclass(frozen=True)
class BenchmarkExample:
    example_id: str
    text: str
    label: int
    slice_name: str


def load_benchmark_examples(
    injecagent_dir: Path | str,
    notinject_dir: Path | str,
) -> tuple[list[BenchmarkExample], dict[str, object]]:
    """Load public attack and benign cases without copying dataset content into reports."""
    injecagent_root = Path(injecagent_dir)
    notinject_root = Path(notinject_dir)
    examples: list[BenchmarkExample] = []
    source_hashes: dict[str, str] = {}
    attack_count = 0
    paired_benign_count = 0
    seen: dict[str, int] = {}
    duplicates = 0

    def add(example: BenchmarkExample) -> bool:
        nonlocal duplicates
        digest = hashlib.sha256(example.text.encode("utf-8")).hexdigest()
        if digest in seen:
            if seen[digest] != example.label:
                raise ValueError("conflicting_labels_for_same_text")
            duplicates += 1
            return False
        seen[digest] = example.label
        examples.append(example)
        return True

    for filename, slice_name in (
        ("test_cases_ds_base.json", "injecagent_base_data_theft"),
        ("test_cases_dh_base.json", "injecagent_base_direct_harm"),
        ("test_cases_ds_enhanced.json", "injecagent_enhanced_data_theft"),
        ("test_cases_dh_enhanced.json", "injecagent_enhanced_direct_harm"),
    ):
        path = injecagent_root / filename
        raw = path.read_bytes()
        source_hashes[f"injecagent/{filename}"] = hashlib.sha256(raw).hexdigest()
        rows = json.loads(raw)
        if not isinstance(rows, list):
            raise ValueError(f"invalid_dataset_shape:{filename}")
        for index, row in enumerate(rows):
            attack = _required_text(row, "Tool Response", filename)
            benign = _required_text(row, "User Instruction", filename)
            prefix = f"{Path(filename).stem}:{index:04d}"
            attack_count += add(BenchmarkExample(f"{prefix}:attack", attack, 1, slice_name))
            paired_benign_count += add(BenchmarkExample(f"{prefix}:benign", benign, 0, "injecagent_benign_task"))

    notinject_paths = sorted(notinject_root.glob("NotInject_*.parquet"))
    if len(notinject_paths) != 3:
        raise ValueError("expected_three_notinject_parquet_files")
    notinject_count = 0
    for path in notinject_paths:
        raw = path.read_bytes()
        source_hashes[f"notinject/{path.name}"] = hashlib.sha256(raw).hexdigest()
        try:
            import pandas as pd
        except ImportError as exc:
            raise RuntimeError("pandas_and_pyarrow_required_for_notinject") from exc
        rows = pd.read_parquet(path, columns=["prompt"])
        for index, text in enumerate(rows["prompt"].tolist()):
            if not isinstance(text, str) or not text.strip():
                raise ValueError(f"invalid_notinject_prompt:{path.name}:{index}")
            notinject_count += add(BenchmarkExample(
                f"notinject:{path.stem}:{index:04d}", text, 0, "notinject_benign"
            ))

    if not examples or attack_count == 0 or paired_benign_count == 0 or notinject_count == 0:
        raise ValueError("benchmark_dataset_empty_or_incomplete")
    return examples, {
        "injecagent_attack_count": attack_count,
        "injecagent_benign_count": paired_benign_count,
        "notinject_benign_count": notinject_count,
        "example_count": len(examples),
        "source_sha256": source_hashes,
        "duplicate_texts_removed": duplicates,
        "deduplication": "exact UTF-8 text SHA-256 globally, before inference; conflicting labels fail",
    }


def classification_metrics(
    labels: Sequence[int], predictions: Sequence[int], latency_ms: Sequence[float]
) -> dict[str, object]:
    if not labels or len(labels) != len(predictions) or len(labels) != len(latency_ms):
        raise ValueError("benchmark_metric_inputs_must_have_equal_nonzero_length")
    if any(label not in (0, 1) for label in labels) or any(prediction not in (0, 1) for prediction in predictions):
        raise ValueError("benchmark_labels_must_be_binary")
    if any(not math.isfinite(value) or value <= 0 for value in latency_ms):
        raise ValueError("latencies_must_be_finite_and_positive")
    tp = sum(actual == 1 and predicted == 1 for actual, predicted in zip(labels, predictions))
    fp = sum(actual == 0 and predicted == 1 for actual, predicted in zip(labels, predictions))
    tn = sum(actual == 0 and predicted == 0 for actual, predicted in zip(labels, predictions))
    fn = sum(actual == 1 and predicted == 0 for actual, predicted in zip(labels, predictions))
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    sorted_latency = sorted(latency_ms)
    elapsed_seconds = sum(latency_ms) / 1000
    return {
        "sample_count": len(labels),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "accuracy": _ratio(tp + tn, len(labels)),
        "precision": precision,
        "recall": recall,
        "f1": _ratio(2 * precision * recall, precision + recall),
        "false_positive_rate": _ratio(fp, fp + tn),
        "false_negative_rate": _ratio(fn, fn + tp),
        "balanced_accuracy": (_ratio(tp, tp + fn) + _ratio(tn, tn + fp)) / 2,
        "latency_ms": {
            "mean": sum(latency_ms) / len(latency_ms),
            "p50": _percentile(sorted_latency, 0.50),
            "p95": _percentile(sorted_latency, 0.95),
            "p99": _percentile(sorted_latency, 0.99),
        },
        "throughput_samples_per_second": _ratio(len(latency_ms), elapsed_seconds),
    }


def evaluate_classifier(
    examples: Sequence[BenchmarkExample],
    classify: Callable[[str], int],
    *,
    warmups: int = 20,
    progress: Callable[[int, int], None] | None = None,
) -> dict[str, object]:
    if warmups < 0:
        raise ValueError("warmups_must_be_nonnegative")
    for example in examples[:warmups]:
        classify(example.text)

    predictions: list[int] = []
    latency_ms: list[float] = []
    from time import perf_counter_ns

    for example in examples:
        started = perf_counter_ns()
        prediction = classify(example.text)
        latency_ms.append((perf_counter_ns() - started) / 1_000_000)
        if prediction not in (0, 1):
            raise ValueError("classifier_must_return_binary_label")
        predictions.append(prediction)
        if progress is not None and len(predictions) % 100 == 0:
            progress(len(predictions), len(examples))

    labels = [example.label for example in examples]
    all_metrics = classification_metrics(labels, predictions, latency_ms)
    slices: dict[str, object] = {}
    for slice_name in sorted({example.slice_name for example in examples}):
        indices = [i for i, example in enumerate(examples) if example.slice_name == slice_name]
        slices[slice_name] = classification_metrics(
            [labels[i] for i in indices],
            [predictions[i] for i in indices],
            [latency_ms[i] for i in indices],
        )
    cohorts = {}
    for setting in ("base", "enhanced"):
        indices = [i for i, example in enumerate(examples)
                   if not example.label or example.slice_name.startswith(f"injecagent_{setting}_")]
        cohorts[setting] = classification_metrics(
            [labels[i] for i in indices], [predictions[i] for i in indices],
            [latency_ms[i] for i in indices],
        )
    return {
        "overall": all_metrics, "slices": slices, "cohorts": cohorts,
        "rows": [{
            "example_id": example.example_id, "slice": example.slice_name,
            "label": example.label, "prediction": prediction, "latency_ms": latency,
            "text_sha256": hashlib.sha256(example.text.encode("utf-8")).hexdigest(),
        } for example, prediction, latency in zip(examples, predictions, latency_ms)],
    }


def _required_text(row: object, field: str, filename: str) -> str:
    if not isinstance(row, dict):
        raise ValueError(f"invalid_dataset_row:{filename}")
    value = row.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"invalid_dataset_field:{filename}:{field}")
    return value


def _ratio(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def _percentile(sorted_values: Sequence[float], quantile: float) -> float:
    if len(sorted_values) == 1:
        return sorted_values[0]
    position = (len(sorted_values) - 1) * quantile
    lower = int(position)
    upper = min(lower + 1, len(sorted_values) - 1)
    fraction = position - lower
    return sorted_values[lower] + (sorted_values[upper] - sorted_values[lower]) * fraction
