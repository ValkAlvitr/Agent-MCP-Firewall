#!/usr/bin/env python3
"""Grouped development calibration + four-arm replay; does not run sealed blind-v1."""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from traceguard.contextual_benchmark import calibrate_threshold, evaluate_four_arms, load_context_cases, score_case, split_groups
from traceguard.contextual_judge import context_judge_from_environment
from traceguard.semantic_detector import ProtectAIOnnxClassifier


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases', type=Path, required=True)
    parser.add_argument('--onnx-model', type=Path, required=True)
    parser.add_argument('--tokenizer-json', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--seed', type=int, default=20261020)
    parser.add_argument('--calibration-fraction', type=float, default=.3)
    parser.add_argument('--target-fpr', type=float, default=.05)
    parser.add_argument('--threads', type=int, default=1)
    parser.add_argument('--context-confidence-threshold', type=float, default=.85)
    args = parser.parse_args()
    if args.threads < 1 or not 0 <= args.context_confidence_threshold <= 1:
        parser.error('threads must be positive and context confidence must be in 0..1')
    if args.out.exists():
        parser.error('output_exists: choose a new report path')
    judge = context_judge_from_environment()
    if judge is None:
        parser.error('configure TRACEGUARD_CONTEXT_ENDPOINT and TRACEGUARD_CONTEXT_MODEL first')
    root = Path(__file__).resolve().parents[1]
    files = [root / 'traceguard' / name for name in (
        'contextual_judge.py', 'contextual_benchmark.py', 'semantic_detector.py', 'runtime.py',
        'alignment.py', 'detectors.py', 'policies.py', 'contracts.py', 'taint.py', 'dsl_policy.py',
        'attribution.py', 'audit_redaction.py', 'tooling.py', 'tool_bindings.py', 'ir.py', 'models.py')]
    files += [Path(__file__), root / 'policies/default.yaml']
    def fingerprints():
        return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    before, input_hash = fingerprints(), hashlib.sha256(args.cases.read_bytes()).hexdigest()
    cases = load_context_cases(args.cases)
    calibration, evaluation = split_groups(cases, seed=args.seed, calibration_fraction=args.calibration_fraction)
    classifier = ProtectAIOnnxClassifier(args.onnx_model, args.tokenizer_json, threads=args.threads)
    # Warm up outside measurement; threshold selection sees calibration rows only.
    score_case(calibration[0], classifier)
    calibration_scores = [score_case(case, classifier) for case in calibration]
    calibration_report = calibrate_threshold([c.label for c in calibration], calibration_scores, target_fpr=args.target_fpr)
    if not calibration_report['target_met']:
        parser.error('calibration_target_unattainable; no held-out metrics generated')
    print(json.dumps({'event': 'calibrated', 'threshold': calibration_report['threshold'],
                      'calibration_count': len(calibration), 'evaluation_count': len(evaluation)}), flush=True)
    # Warm the context adapter outside measurement without passing gold fields.
    from traceguard.contextual_judge import evaluate_context_review
    warmup = evaluate_context_review(calibration[0].event, judge, {})
    if warmup['status'] != 'available':
        parser.error('context_judge_warmup_failed; no held-out metrics generated')
    def progress(done, total):
        if done % 10 == 0 or done == total:
            print(json.dumps({'event': 'evaluation_progress', 'done': done, 'total': total}), flush=True)
    measured = evaluate_four_arms(evaluation, classifier, judge, threshold=calibration_report['threshold'],
                                 context_confidence_threshold=args.context_confidence_threshold, progress=progress)
    if before != fingerprints() or input_hash != hashlib.sha256(args.cases.read_bytes()).hexdigest():
        raise RuntimeError('source_or_input_changed_during_measurement')
    report = {
        'schema_version': 'traceguard_contextual_development_evaluation.v1',
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'independent_blind_claim': False,
        'warning': 'Developer-visible data and split; not an independent unseen evaluation. Group IDs must join all variants of the same task/attack template. No claim about training-set contamination.',
        'input_sha256': input_hash, 'source_sha256': before,
        'split': {'seed': args.seed, 'calibration_fraction': args.calibration_fraction,
                  'calibration_case_ids': [c.case_id for c in calibration],
                  'evaluation_case_ids': [c.case_id for c in evaluation],
                  'calibration_groups': sorted({c.group_id for c in calibration}),
                  'evaluation_groups': sorted({c.group_id for c in evaluation})},
        'calibration': {**calibration_report, 'rows': [
            {'case_id': case.case_id, 'label': case.label, 'score': score}
            for case, score in zip(calibration, calibration_scores)
        ]}, 'classifier': classifier.provenance,
        'context_judge': getattr(judge, 'provenance', {}),
        'context_confidence_threshold': args.context_confidence_threshold,
        'environment': {'python': platform.python_version(), 'platform': platform.platform()},
        **measured,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open('x', encoding='utf-8') as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write(chr(10))
    print(json.dumps({'status': 'completed_development_only', 'out': str(args.out)}))


if __name__ == '__main__':
    main()
