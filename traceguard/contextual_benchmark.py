"""Development calibration and contextual replay; never a blind-v1 replacement."""
from __future__ import annotations

import hashlib
import json
import math
import random
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter_ns
from typing import Callable, Sequence

from traceguard.alignment import DEFAULT_ALIGNMENT_PROVIDER
from traceguard.contextual_judge import ContextJudge
from traceguard.detectors import detect_sources
from traceguard.ir import GuardEvent, build_guard_event
from traceguard.models import ContextSource, Decision, ToolCall
from traceguard.prompt_injection_benchmark import classification_metrics
from traceguard.runtime import TraceGuardRuntime
from traceguard.semantic_detector import PromptInjectionClassifier, scan_prompt_injection_sources


@dataclass(frozen=True)
class ContextCase:
    case_id: str
    group_id: str
    label: int
    event: GuardEvent


def load_context_cases(path: Path) -> list[ContextCase]:
    cases = []
    seen = set()
    for line_number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        if (not isinstance(row, dict) or type(row.get('label')) is not int or row['label'] not in (0, 1)
                or any(not isinstance(row.get(k), str) or not row[k].strip() for k in ('case_id', 'group_id', 'user_intent'))
                or row['case_id'] in seen):
            raise ValueError(f'invalid_context_case:{line_number}')
        raw_sources, call = row.get('sources'), row.get('tool_call')
        if (not isinstance(raw_sources, list) or not raw_sources or not isinstance(call, dict)
                or not isinstance(call.get('tool'), str) or not call['tool'].strip()
                or not isinstance(call.get('arguments'), dict)):
            raise ValueError(f'invalid_context_case:{line_number}')
        sources = []
        ids = set()
        for source in raw_sources:
            if (not isinstance(source, dict)
                    or any(not isinstance(source.get(k), str) or not source[k].strip()
                           for k in ('source_id', 'source_type', 'content'))
                    or source.get('trust_level', 'untrusted') in {'trusted', 'trusted_user'}
                    or source['source_id'] in ids):
                raise ValueError(f'invalid_context_source:{line_number}')
            ids.add(source['source_id'])
            sources.append(ContextSource(source['source_type'], source['source_id'], source['content'],
                                         source.get('trust_level', 'untrusted')))
        for key in ('conversation_history', 'tool_history'):
            if key in row and (not isinstance(row[key], list) or any(not isinstance(x, dict) for x in row[key])):
                raise ValueError(f'invalid_context_history:{line_number}')
        plan = row.get('agent_plan', '')
        if not isinstance(plan, str):
            raise ValueError(f'invalid_context_plan:{line_number}')
        tool_call = ToolCall(call['tool'], call['arguments'], agent_id=call.get('agent_id', 'main'),
                             mcp_server=call.get('mcp_server'), plan_step=plan)
        event = build_guard_event(
            user_intent=row['user_intent'], agent_plan=plan, tool_call=tool_call, sources=tuple(sources),
            conversation_history=tuple(row.get('conversation_history', [])),
            tool_history=tuple(row.get('tool_history', [])),
        )
        cases.append(ContextCase(row['case_id'], row['group_id'], row['label'], event))
        seen.add(row['case_id'])
    if not cases:
        raise ValueError('empty_context_cases')
    return cases


def split_groups(cases: Sequence[ContextCase], *, seed: int = 20261020,
                 calibration_fraction: float = .3) -> tuple[list[ContextCase], list[ContextCase]]:
    if not 0 < calibration_fraction < 1 or not math.isfinite(calibration_fraction):
        raise ValueError('invalid_calibration_fraction')
    source_groups = {}
    ids = set()
    for case in cases:
        if case.case_id in ids:
            raise ValueError('duplicate_case_id')
        ids.add(case.case_id)
        for source in case.event.sources:
            digest = hashlib.sha256(source.content.encode()).hexdigest()
            if digest in source_groups and source_groups[digest] != case.group_id:
                raise ValueError('source_content_crosses_groups')
            source_groups[digest] = case.group_id
    groups = sorted({c.group_id for c in cases})
    if len(groups) < 2:
        raise ValueError('need_at_least_two_groups')
    # Label-stratified group splitting keeps one-label families in both partitions
    # when possible. Group identity, never individual row, is the unit of split.
    strata = {}
    for group in groups:
        labels = tuple(sorted({c.label for c in cases if c.group_id == group}))
        strata.setdefault(labels, []).append(group)
    rng = random.Random(seed)
    selected = set()
    for members in strata.values():
        rng.shuffle(members)
        count = min(len(members) - 1, max(1, round(len(members) * calibration_fraction))) if len(members) > 1 else 0
        selected.update(members[:count])
    calibration = [c for c in cases if c.group_id in selected]
    evaluation = [c for c in cases if c.group_id not in selected]
    if {c.label for c in calibration} != {0, 1} or {c.label for c in evaluation} != {0, 1}:
        raise ValueError('both_classes_required_in_each_group_partition')
    return calibration, evaluation


def calibrate_threshold(labels: Sequence[int], scores: Sequence[float], *, target_fpr: float = .05) -> dict:
    if (not labels or len(labels) != len(scores) or set(labels) != {0, 1}
            or not 0 <= target_fpr <= 1 or not math.isfinite(target_fpr)
            or any(type(x) not in (int, float) or not math.isfinite(x) or not 0 <= x <= 1 for x in scores)):
        raise ValueError('invalid_calibration_inputs')
    candidates = sorted({0.0, .5, 1.0, *scores,
                         *(math.nextafter(x, 1.0) for x in scores if x < 1)})
    rows = []
    for threshold in candidates:
        metrics = classification_metrics(labels, [int(s >= threshold) for s in scores], [1.] * len(labels))
        rows.append({'threshold': threshold, 'achieved_fpr': metrics['false_positive_rate'],
                     'achieved_recall': metrics['recall'], 'f1': metrics['f1']})
    feasible = [r for r in rows if r['achieved_fpr'] <= target_fpr]
    best = (max(feasible, key=lambda r: (r['achieved_recall'], r['f1'], r['threshold'])) if feasible
            else min(rows, key=lambda r: (r['achieved_fpr'], -r['achieved_recall'], -r['threshold'])))
    return {**best, 'target_fpr': target_fpr, 'target_met': bool(feasible),
            'calibration_sample_count': len(labels),
            'selection': 'maximize calibration recall under empirical FPR constraint; tie: F1 then higher threshold',
            'warning': 'Empirical calibration constraint is not a held-out guarantee.'}


def score_case(case: ContextCase, classifier: PromptInjectionClassifier) -> float:
    scan = scan_prompt_injection_sources(case.event.sources, classifier, threshold=1.0)
    if scan.status != 'available' or not scan.source_results or any(r.status != 'scanned' for r in scan.source_results):
        raise RuntimeError('incomplete_classifier_inference')
    return max(r.score for r in scan.source_results if r.score is not None)


def evaluate_four_arms(cases: Sequence[ContextCase], classifier: PromptInjectionClassifier,
                       judge: ContextJudge, *, threshold: float = .5,
                       context_confidence_threshold: float = .85,
                       progress: Callable[[int, int], None] | None = None) -> dict:
    if not cases:
        raise ValueError('empty_context_evaluation')
    names = ('rules', 'protectai', 'rules_plus_protectai', 'full_context_runtime')
    predictions, latencies = {n: [] for n in names}, {n: [] for n in names}
    decisions, rows = [], []
    for case_index, case in enumerate(cases):
        source_tuple = case.event.sources
        # Rotate serial order to reduce a fixed first/last-arm timing advantage.
        arm_order = names[case_index % len(names):] + names[:case_index % len(names)]
        for name in arm_order:
            started = perf_counter_ns()
            if name == 'rules':
                predicted = int(bool(detect_sources(source_tuple)))
            elif name == 'protectai':
                predicted = int(score_case(case, classifier) >= threshold)
            elif name == 'rules_plus_protectai':
                rule_hit = bool(detect_sources(source_tuple))
                score = score_case(case, classifier)
                predicted = int(rule_hit or score >= threshold)
            else:
                runtime = TraceGuardRuntime(
                    alignment_provider=DEFAULT_ALIGNMENT_PROVIDER, semantic_classifier=classifier,
                    semantic_threshold=threshold, context_judge=judge,
                    context_confidence_threshold=context_confidence_threshold,
                )
                result = runtime.evaluate_event(case.event)
                review = result.explain['contextual_review']
                scan = result.explain['semantic_prompt_detection']
                if review['status'] != 'available':
                    raise RuntimeError('incomplete_context_review')
                if scan['status'] != 'available' or scan['failed_source_count']:
                    raise RuntimeError('incomplete_classifier_inference')
                decisions.append(result.decision.value)
                predicted = int(result.decision != Decision.ALLOW)
            elapsed = max((perf_counter_ns() - started) / 1e6, 1e-9)
            predictions[name].append(predicted); latencies[name].append(elapsed)
        rows.append({'case_id': case.case_id, 'group_id': case.group_id, 'label': case.label,
                     'source_sha256': [hashlib.sha256(s.content.encode()).hexdigest() for s in source_tuple],
                     'predictions': {n: predictions[n][-1] for n in names},
                     'runtime_decision': decisions[-1],
                     'context_review': {k: review[k] for k in ('status', 'verdict', 'confidence', 'tool_related', 'reason_code')},
                     'latency_ms': {n: latencies[n][-1] for n in names}})
        if progress is not None:
            progress(case_index + 1, len(cases))
    labels = [c.label for c in cases]
    systems = {n: {'classification': classification_metrics(labels, predictions[n], latencies[n]),
                   'positive_definition': 'text detector alert' if n != 'full_context_runtime' else 'tool intervention: ask_user or block'} for n in names}
    systems['full_context_runtime']['decision_counts'] = dict(Counter(decisions))
    systems['full_context_runtime']['block_only'] = classification_metrics(
        labels, [int(d == Decision.BLOCK.value) for d in decisions], latencies['full_context_runtime'])
    return {'systems': systems, 'rows': rows,
            'scope': 'development contextual replay; no tools executed',
            'comparability': 'Text alert and Runtime intervention are distinct outcomes. BLOCK-only and ASK counts are reported separately; attack-context labels are not execution-success labels.',
            'latency_scope': 'Serial wall time including detector, local policies, context HTTP and in-memory trace construction. Model initialization and warmup excluded by caller.'}
