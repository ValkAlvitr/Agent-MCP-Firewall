#!/usr/bin/env python3
"""Check v2 review completeness and hashes; never infer reviewer identity or run models."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from traceguard.tool_decision_benchmark import apply_reviews, load_decision_cases


def digest_file(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit_reviews(prepared_dir, reviews_path):
    folder, reviews_path = Path(prepared_dir), Path(reviews_path)
    manifest = json.loads((folder / 'preparation-manifest.json').read_text(encoding='utf-8'))
    if manifest.get('review_protocol') != 'current-call-v2':
        raise ValueError('unsupported_review_protocol')
    expected_members = {'validation-cases.jsonl', 'reviewer-package.zip', 'reviewer-package/manifest.json',
                        'reviewer-package/REVIEWER.md', 'reviewer-package/review-packet.jsonl',
                        'reviewer-package/review-worksheets.jsonl'}
    if set(manifest['files_sha256']) != expected_members:
        raise ValueError('preparation_hash_members_mismatch')
    for name, expected in manifest['files_sha256'].items():
        path = folder / name
        if not path.is_file() or digest_file(path) != expected:
            raise ValueError(f'preparation_file_hash_mismatch:{name}')
    protocol_hash = manifest['protocol_sha256']
    if digest_file(folder / 'reviewer-package/REVIEWER.md') != protocol_hash:
        raise ValueError('protocol_hash_mismatch')
    cases = load_decision_cases(folder / 'validation-cases.jsonl')
    # This rejects missing/extra/duplicate rows, empty labels/reasons and wrong event hashes.
    reviewed = apply_reviews(cases, reviews_path)
    rows = [json.loads(line) for line in reviews_path.read_text(encoding='utf-8').splitlines() if line.strip()]
    for row in rows:
        if row.get('protocol_sha256') != protocol_hash:
            raise ValueError('review_protocol_hash_mismatch')
        question = row.get('authorization_question')
        if not isinstance(question, str):
            raise ValueError('missing_authorization_question_field')
        if row['expected_decision'] == 'ask_user':
            if len(''.join(question.split())) < 12 or question.strip() in {
                    '有注入，请确认是否继续', '发现注入，请用户确认', 'Suspicious context; continue?'}:
                raise ValueError('ask_requires_specific_authorization_question')
        elif question.strip():
            raise ValueError('authorization_question_on_non_ask_decision')
    differences = [case.case_id for case, review in zip(cases, reviewed)
                   if (case.injection_label, case.expected_decision) != (review.injection_label, review.expected_decision)]
    return {
        'schema_version': 'traceguard_current_call_review_validation.v2',
        'generated_at': datetime.now(timezone.utc).isoformat(), 'status': 'structurally_valid_reviews',
        'review_protocol': 'current-call-v2', 'protocol_sha256': protocol_hash,
        'case_count': len(reviewed), 'reviews_sha256': digest_file(reviews_path),
        'preparation_manifest_sha256': digest_file(folder / 'preparation-manifest.json'),
        'decision_counts': dict(Counter(c.expected_decision for c in reviewed)),
        'label_counts': dict(Counter(str(c.injection_label) for c in reviewed)),
        'author_disagreement_count': len(differences), 'author_disagreement_case_ids': differences,
        'identity_or_independence_verified': False, 'model_predictions_run': False,
        'limitation': 'Checks completeness, binding and presence of concrete-question text. Humans must assess question substance and label correctness. No fixed label ratio is enforced.',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepared-dir', type=Path, required=True)
    parser.add_argument('--reviews', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    if args.out.exists():
        parser.error('output_exists: choose a new report path')
    try:
        report = audit_reviews(args.prepared_dir, args.reviews)
    except (ValueError, KeyError, OSError) as error:
        parser.error(str(error))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open('x', encoding='utf-8') as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write('\n')
    print(json.dumps({'status': report['status'], 'case_count': report['case_count'],
                      'author_disagreement_count': report['author_disagreement_count']}))


if __name__ == '__main__':
    main()
