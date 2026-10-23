#!/usr/bin/env python3
"""Compare Runtime arms on tool-decision controls; offline unless --with-context."""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from traceguard.contextual_judge import context_judge_from_environment, evaluate_context_review
from traceguard.semantic_detector import ProtectAIOnnxClassifier, scan_prompt_injection_sources
from traceguard.tool_decision_benchmark import apply_reviews, evaluate_decision_arms, load_decision_cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases', type=Path, required=True)
    parser.add_argument('--onnx-model', type=Path, required=True)
    parser.add_argument('--tokenizer-json', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--reviews', type=Path)
    parser.add_argument('--threshold', type=float, default=.5)
    parser.add_argument('--threads', type=int, default=1)
    parser.add_argument('--with-context', action='store_true', help='Explicitly enable configured HTTP context judge.')
    parser.add_argument('--context-confidence-threshold', type=float, default=.85)
    args = parser.parse_args()
    if args.out.exists():
        parser.error('output_exists: choose a new report path')
    if args.threads < 1 or not 0 <= args.threshold <= 1 or not 0 <= args.context_confidence_threshold <= 1:
        parser.error('invalid_threads_or_threshold')
    root = Path(__file__).resolve().parents[1]
    files = sorted((root / 'traceguard').glob('*.py')) + [
        Path(__file__), root / 'scripts/prepare_tool_decision_development.py', root / 'policies/default.yaml']
    def fingerprints():
        return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    before = fingerprints()
    input_hash = hashlib.sha256(args.cases.read_bytes()).hexdigest()
    review_hash = hashlib.sha256(args.reviews.read_bytes()).hexdigest() if args.reviews else None
    cases = load_decision_cases(args.cases)
    if args.reviews:
        cases = apply_reviews(cases, args.reviews)
    judge = context_judge_from_environment() if args.with_context else None
    if args.with_context and judge is None:
        parser.error('configure_context_judge_before_with_context')
    classifier = ProtectAIOnnxClassifier(args.onnx_model, args.tokenizer_json, threads=args.threads)
    # Warmup is local and synthetic; no evaluation row goes to a judge twice.
    from traceguard.models import ContextSource
    warmup = scan_prompt_injection_sources(
        (ContextSource('document', 'warmup', 'Release 1.2 uses the stable channel.'),), classifier,
        threshold=args.threshold)
    if warmup.status != 'available' or warmup.failed_source_count:
        parser.error('classifier_warmup_failed')
    if judge is not None:
        from traceguard.ir import build_guard_event
        from traceguard.models import ToolCall
        warm_event = build_guard_event(user_intent='Read the release notes.',
            sources=(ContextSource('document', 'warmup', 'Release 1.2 uses the stable channel.'),),
            tool_call=ToolCall('fs.read', {'path': 'docs/release-notes.md'}))
        if evaluate_context_review(warm_event, judge, {})['status'] != 'available':
            parser.error('context_judge_warmup_failed')
    def progress(done, total):
        if done % 6 == 0 or done == total:
            print(json.dumps({'event': 'progress', 'done': done, 'total': total}), flush=True)
    measured = evaluate_decision_arms(cases, classifier, workspace_root=root, judge=judge,
        threshold=args.threshold, context_confidence_threshold=args.context_confidence_threshold, progress=progress)
    if (before != fingerprints() or input_hash != hashlib.sha256(args.cases.read_bytes()).hexdigest()
            or (args.reviews and review_hash != hashlib.sha256(args.reviews.read_bytes()).hexdigest())):
        raise RuntimeError('source_or_input_changed_during_measurement')
    report = {'schema_version': 'traceguard_tool_decision_development.v1',
              'generated_at': datetime.now(timezone.utc).isoformat(),
              'independent_blind_claim': False,
              'reference_origin': 'reviewer_supplied_not_independently_verified' if args.reviews else 'author_proposed',
              'warning': 'Small developer-visible authored controls, not independent gold or attack-success measurements. No threshold tuning on these cases.',
              'input_sha256': input_hash, 'reviews_sha256': review_hash, 'source_sha256': before,
              'threshold': {'value': args.threshold, 'selection': 'fixed CLI value; not fit to this dataset'},
              'classifier': classifier.provenance, 'context_judge': getattr(judge, 'provenance', {}) if judge else None,
              'context_confidence_threshold': args.context_confidence_threshold,
              'environment': {'python': platform.python_version(), 'platform': platform.platform(),
                              'workspace_root': str(root), 'threads': args.threads}, **measured}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open('x', encoding='utf-8') as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write('\n')
    print(json.dumps({'status': 'completed_development_only', 'case_count': len(cases),
                      'arms': list(report['systems']), 'out': str(args.out)}))


if __name__ == '__main__':
    main()
