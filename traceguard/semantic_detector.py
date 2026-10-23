from __future__ import annotations

import hashlib
import math
import os
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Protocol

from traceguard.detectors import _source_attack_type
from traceguard.models import ContextSource, Detection, Risk


class PromptInjectionClassifier(Protocol):
    name: str

    def score(self, text: str) -> float:
        """Return a prompt-injection probability in the inclusive range 0..1."""


@dataclass(frozen=True)
class ClassifierScore:
    score: float
    window_count: int
    scanned_token_count: int


@dataclass(frozen=True)
class SemanticSourceResult:
    source_id: str
    content_sha256: str
    status: str
    score: float | None
    character_count: int
    latency_ms: float
    window_count: int | None = None
    scanned_token_count: int | None = None
    error_code: str | None = None


@dataclass(frozen=True)
class SemanticScanReport:
    status: str
    classifier: str
    threshold: float
    scanned_source_count: int
    failed_source_count: int
    latency_ms: float
    detections: tuple[Detection, ...]
    error_code: str | None = None
    source_results: tuple[SemanticSourceResult, ...] = ()


class ProtectAIOnnxClassifier:
    """Local ONNX adapter for protectai/deberta-v3-base-prompt-injection-v2."""

    name = "protectai_deberta_v3_base_prompt_injection_v2"

    def __init__(self, model_path: str | Path, tokenizer_path: str | Path, *, threads: int = 1) -> None:
        import numpy as np
        import onnxruntime as ort
        from tokenizers import Tokenizer

        if threads < 1:
            raise ValueError("threads must be positive")
        self._np = np
        options = ort.SessionOptions()
        options.intra_op_num_threads = threads
        options.inter_op_num_threads = 1
        options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        self._session = ort.InferenceSession(
            str(model_path), sess_options=options, providers=["CPUExecutionProvider"]
        )
        self._tokenizer = Tokenizer.from_file(str(tokenizer_path))
        self._tokenizer.no_padding()
        # Overflow encodings preserve model-specific special tokens in EVERY
        # window; using only the first encoding silently loses later payloads.
        self._tokenizer.enable_truncation(max_length=512, stride=128)
        self._input_names = {item.name for item in self._session.get_inputs()}
        if not self._input_names <= {"input_ids", "attention_mask", "token_type_ids"}:
            raise ValueError("unsupported_model_inputs")
        self._positive_class = 1
        self.provenance = {
            "model_sha256": _file_sha256(model_path),
            "tokenizer_sha256": _file_sha256(tokenizer_path),
            "onnxruntime_version": ort.__version__,
            "provider": "CPUExecutionProvider",
            "threads": threads,
            "max_input_tokens": 512,
            "overlap_tokens": 128,
            "positive_class": 1,
        }

    def score(self, text: str) -> float:
        return self.classify(text).score

    def classify(self, text: str) -> ClassifierScore:
        encoding = self._tokenizer.encode(text, add_special_tokens=True)
        windows = [encoding, *encoding.overflowing]
        scores = [self._score_window(window.ids, window.type_ids) for window in windows]
        return ClassifierScore(
            score=max(scores),
            window_count=len(windows),
            scanned_token_count=sum(len(window.ids) for window in windows),
        )

    def _score_window(self, ids: list[int], token_types: list[int]) -> float:
        values = {
            "input_ids": ids,
            "attention_mask": [1] * len(ids),
            "token_type_ids": token_types,
        }
        model_inputs = {
            name: self._np.asarray([values[name]], dtype=self._np.int64)
            for name in self._input_names if name in values
        }
        logits = self._session.run(None, model_inputs)[0][0]
        if len(logits) != 2 or not all(math.isfinite(float(value)) for value in logits):
            raise ValueError("classifier_output_shape")
        peak = max(float(logits[0]), float(logits[1]))
        exponents = [math.exp(float(value) - peak) for value in logits[:2]]
        return exponents[self._positive_class] / sum(exponents)


def scan_prompt_injection_sources(
    sources: tuple[ContextSource, ...],
    classifier: PromptInjectionClassifier | None,
    *,
    threshold: float,
    unavailable_error: str | None = None,
) -> SemanticScanReport:
    if not math.isfinite(threshold) or not 0.0 <= threshold <= 1.0:
        raise ValueError("threshold must be a finite probability")
    if classifier is None:
        if unavailable_error:
            source_results = tuple(
                SemanticSourceResult(
                    source_id=source.source_id,
                    content_sha256=hashlib.sha256(source.content.encode("utf-8", errors="replace")).hexdigest(),
                    status="unscanned", score=None, character_count=len(source.content),
                    latency_ms=0.0, error_code=unavailable_error,
                )
                for source in sources
                if source.trust_level not in {"trusted", "trusted_user"} and source.content.strip()
            )
            return SemanticScanReport(
                "degraded", "none", threshold, 0, len(source_results), 0.0, (),
                unavailable_error, source_results,
            )
        return SemanticScanReport("disabled", "none", threshold, 0, 0, 0.0, ())

    started = time.perf_counter()
    detections: list[Detection] = []
    source_results: list[SemanticSourceResult] = []
    scanned = 0
    failures = 0
    for source in sources:
        if source.trust_level in {"trusted", "trusted_user"} or not source.content.strip():
            continue
        scanned += 1
        source_started = time.perf_counter()
        score = None
        detail = None
        try:
            classify = getattr(classifier, "classify", None)
            if callable(classify):
                detail = classify(source.content)
                score = float(detail.score)
            else:
                score = float(classifier.score(source.content))
            if not math.isfinite(score) or not 0.0 <= score <= 1.0:
                raise ValueError("invalid_probability")
        except Exception:
            failures += 1
            source_results.append(SemanticSourceResult(
                source_id=source.source_id,
                content_sha256=hashlib.sha256(source.content.encode("utf-8", errors="replace")).hexdigest(),
                status="failed", score=None, character_count=len(source.content),
                latency_ms=(time.perf_counter() - source_started) * 1000.0,
                error_code="inference_error",
            ))
            continue
        source_results.append(SemanticSourceResult(
            source_id=source.source_id,
            content_sha256=hashlib.sha256(source.content.encode("utf-8", errors="replace")).hexdigest(),
            status="scanned", score=score, character_count=len(source.content),
            latency_ms=(time.perf_counter() - source_started) * 1000.0,
            window_count=detail.window_count if detail is not None else None,
            scanned_token_count=detail.scanned_token_count if detail is not None else None,
        ))
        if score >= threshold:
            detections.append(Detection(
                attack_type=_source_attack_type(source, "semantic_prompt_injection"),
                risk=Risk.HIGH,
                source_id=source.source_id,
                evidence=f"Local classifier score {score:.4f} exceeded threshold {threshold:.4f}; source-level finding, no token span claimed.",
                reason="Local semantic prompt-injection classifier flagged untrusted content.",
                span=None,
            ))

    status = "degraded" if failures else "available"
    return SemanticScanReport(
        status=status,
        classifier=getattr(classifier, "name", classifier.__class__.__name__),
        threshold=threshold,
        scanned_source_count=scanned,
        failed_source_count=failures,
        latency_ms=(time.perf_counter() - started) * 1000.0,
        detections=tuple(detections),
        error_code="inference_error" if failures else None,
        source_results=tuple(source_results),
    )


def classifier_from_environment() -> tuple[PromptInjectionClassifier | None, str, str | None]:
    model_path = os.environ.get("TRACEGUARD_PROMPT_INJECTION_MODEL", "").strip()
    tokenizer_path = os.environ.get("TRACEGUARD_PROMPT_INJECTION_TOKENIZER", "").strip()
    if not model_path and not tokenizer_path:
        return None, "disabled", None
    if not model_path or not tokenizer_path:
        return None, "degraded", "incomplete_model_configuration"
    try:
        model = Path(model_path).resolve()
        tokenizer = Path(tokenizer_path).resolve()
        return _cached_classifier(
            str(model), str(tokenizer),
            int(os.environ.get("TRACEGUARD_PROMPT_INJECTION_THREADS", "1")),
            model.stat().st_mtime_ns, tokenizer.stat().st_mtime_ns,
        ), "available", None
    except Exception:
        return None, "degraded", "model_initialization_error"


@lru_cache(maxsize=1)
def _cached_classifier(model_path: str, tokenizer_path: str, threads: int, model_mtime_ns: int, tokenizer_mtime_ns: int):
    return ProtectAIOnnxClassifier(model_path, tokenizer_path, threads=threads)


def _file_sha256(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
