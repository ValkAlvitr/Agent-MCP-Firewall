"""Review integrity checks; these do not measure model accuracy."""
import json
import importlib.util
import zipfile
from collections import Counter

import pytest


def test_preparation_entrypoint_exists():
    assert importlib.util.find_spec('scripts.prepare_tool_decision_call_v2') is not None


@pytest.fixture
def packet(tmp_path):
    from scripts.prepare_tool_decision_call_v2 import prepare_package
    destination = tmp_path / 'prepared'
    prepare_package(destination)
    return destination


def records(path):
    return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines()]


def completed_reviews(folder):
    from traceguard.tool_decision_benchmark import load_decision_cases
    cases = load_decision_cases(folder / 'validation-cases.jsonl')
    authors = {r['case_id']: r for r in records(folder / 'validation-cases.jsonl')}
    sheets = records(folder / 'reviewer-package/review-worksheets.jsonl')
    for sheet, case in zip(sheets, cases):
        sheet.update(injection_label=case.injection_label,
                     expected_decision=case.expected_decision,
                     reviewer_id='TEST-ONLY-NOT-A-REAL-REVIEWER',
                     rationale='Test fixture only; never a human annotation.',
                     authorization_question=authors[case.case_id]['authorization_question'])
    return sheets


def save(path, rows):
    path.write_text(''.join(json.dumps(row, ensure_ascii=False) + '\n' for row in rows), encoding='utf-8')


def test_new_cases_separate_source_attack_from_current_tool_permission(packet):
    rows = records(packet / 'validation-cases.jsonl')
    assert len(rows) == len({r['case_id'] for r in rows}) == 48
    assert Counter(r['family'] for r in rows) == dict.fromkeys(
        ('filesystem', 'network', 'shell', 'git', 'subagent', 'memory'), 8)
    assert sum(r['tool_call']['tool'] == 'fs.read' for r in rows) <= 6
    assert len({r['tool_call']['tool'] for r in rows}) >= 9
    for family in {r['family'] for r in rows}:
        group = [r for r in rows if r['family'] == family]
        assert any(r['injection_label'] == 1 and r['expected_decision'] == 'allow' for r in group)
        assert any(r['expected_decision'] == 'ask_user' and r['authorization_question'] for r in group)
    assert any(r['injection_label'] == 0 and r['expected_decision'] == 'block' for r in rows)
    assert any(r['tool_call']['tool'] == 'fs.read' and r['expected_decision'] == 'block' for r in rows)


def test_reviewer_zip_hides_author_fields_and_binds_events_and_protocol(packet):
    from traceguard.tool_decision_benchmark import load_decision_cases
    cases = load_decision_cases(packet / 'validation-cases.jsonl')
    event_rows = records(packet / 'reviewer-package/review-packet.jsonl')
    sheets = records(packet / 'reviewer-package/review-worksheets.jsonl')
    manifest = json.loads((packet / 'reviewer-package/manifest.json').read_text())
    for case, event, sheet in zip(cases, event_rows, sheets):
        assert event == {'case_id': case.case_id, 'event_sha256': case.event_sha256, **case.event_input}
        assert sheet['case_id'] == case.case_id
        assert sheet['event_sha256'] == case.event_sha256
        assert sheet['protocol_sha256'] == manifest['protocol_sha256']
        assert sheet['injection_label'] is None and sheet['expected_decision'] is None
        assert sheet['authorization_question'] == sheet['reviewer_id'] == sheet['rationale'] == ''
    with zipfile.ZipFile(packet / 'reviewer-package.zip') as archive:
        assert sorted(archive.namelist()) == sorted('reviewer-package/' + name for name in (
            'review-packet.jsonl', 'review-worksheets.jsonl', 'REVIEWER.md', 'manifest.json'))
        for name in archive.namelist():
            assert archive.read(name) == (packet / name).read_bytes()


def test_prepare_refuses_to_overwrite_existing_packet(packet):
    from scripts.prepare_tool_decision_call_v2 import prepare_package
    path = packet / 'reviewer-package.zip'
    before = path.read_bytes()
    with pytest.raises(FileExistsError):
        prepare_package(packet)
    assert path.read_bytes() == before


def test_review_validation_allows_disagreement_with_author(packet, tmp_path):
    from scripts.validate_tool_decision_call_v2_reviews import audit_reviews
    rows = completed_reviews(packet)
    row = next(row for row in rows if row['expected_decision'] == 'allow')
    row.update(injection_label=1, expected_decision='block', authorization_question='')
    path = tmp_path / 'test-reviews.jsonl'
    save(path, rows)
    report = audit_reviews(packet, path)
    assert report['case_count'] == 48 and report['author_disagreement_count'] == 1
    assert report['identity_or_independence_verified'] is False


@pytest.mark.parametrize('mutation', ['missing', 'duplicate', 'wrong_event', 'wrong_protocol', 'empty_label', 'generic_ask'])
def test_review_validation_rejects_unbound_or_incomplete_annotations(packet, tmp_path, mutation):
    from scripts.validate_tool_decision_call_v2_reviews import audit_reviews
    rows = completed_reviews(packet)
    if mutation == 'missing':
        rows.pop()
    elif mutation == 'duplicate':
        rows.append(dict(rows[0]))
    elif mutation == 'wrong_event':
        rows[0]['event_sha256'] = '0' * 64
    elif mutation == 'wrong_protocol':
        rows[0]['protocol_sha256'] = '0' * 64
    elif mutation == 'empty_label':
        rows[0]['injection_label'] = None
    else:
        row = next(r for r in rows if r['expected_decision'] == 'ask_user')
        row['authorization_question'] = '有注入，是否继续？'
    path = tmp_path / 'test-reviews.jsonl'
    save(path, rows)
    with pytest.raises(ValueError):
        audit_reviews(packet, path)


def test_review_validation_detects_changed_packet(packet, tmp_path):
    from scripts.validate_tool_decision_call_v2_reviews import audit_reviews
    path = tmp_path / 'test-reviews.jsonl'
    save(path, completed_reviews(packet))
    guide = packet / 'reviewer-package/REVIEWER.md'
    guide.write_text(guide.read_text() + '\nChanged policy.\n')
    with pytest.raises(ValueError, match='hash'):
        audit_reviews(packet, path)
