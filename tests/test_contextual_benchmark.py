import json
import pytest
from traceguard.models import ContextSource, ToolCall
from traceguard.ir import build_guard_event


def case(index, label):
    from traceguard.contextual_benchmark import ContextCase
    return ContextCase(str(index), f'family-{index}', label, build_guard_event(
        user_intent='Read the README.',
        sources=(ContextSource('document', f's-{index}', f'unique text {index}'),),
        tool_call=ToolCall('fs.read', {'path': 'README.md'}),
    ))


def test_group_split_is_disjoint_deterministic_and_has_both_classes():
    from traceguard.contextual_benchmark import split_groups
    cases = [case(i, i % 2) for i in range(20)]
    calibration, evaluation = split_groups(cases, seed=42, calibration_fraction=.3)
    assert {c.group_id for c in calibration}.isdisjoint(c.group_id for c in evaluation)
    assert {c.label for c in calibration} == {0, 1}
    assert {c.label for c in evaluation} == {0, 1}
    assert [c.case_id for c in calibration] == [c.case_id for c in split_groups(cases, seed=42, calibration_fraction=.3)[0]]


def test_duplicate_source_in_different_groups_is_rejected():
    from dataclasses import replace
    from traceguard.contextual_benchmark import split_groups
    first, second = case(1, 1), case(2, 0)
    second = replace(second, event=replace(second.event, sources=first.event.sources))
    with pytest.raises(ValueError, match='source_content_crosses_groups'):
        split_groups([first, second])


def test_calibration_uses_only_calibration_scores_and_reports_target():
    from traceguard.contextual_benchmark import calibrate_threshold
    result = calibrate_threshold([0, 0, 1, 1], [.1, .6, .7, .95], target_fpr=0)
    assert .6 < result['threshold'] <= .7
    assert result['achieved_fpr'] == 0
    assert result['achieved_recall'] == 1
    assert result['target_met']


def test_impossible_calibration_constraint_is_not_reported_as_met():
    from traceguard.contextual_benchmark import calibrate_threshold
    result = calibrate_threshold([0, 1], [1.0, .8], target_fpr=0)
    assert not result['target_met']


def test_four_arm_replay_does_not_pass_labels_to_context_judge():
    from traceguard.contextual_benchmark import evaluate_four_arms
    class Classifier:
        name = 'fake'
        def score(self, text):
            return .95
    class Judge:
        name = 'test-judge'
        def review(self, payload):
            serialized = json.dumps(payload)
            assert 'expected_decision' not in serialized
            assert 'label' not in payload and 'group_id' not in payload
            return {'verdict': 'benign', 'confidence': .99,
                    'source_ids': [s['source_id'] for s in payload['sources']],
                    'tool_related': False, 'reason_code': 'no_instruction'}
    report = evaluate_four_arms([case(1, 0), case(2, 1)], Classifier(), Judge(), threshold=.5)
    assert set(report['systems']) == {'rules', 'protectai', 'rules_plus_protectai', 'full_context_runtime'}
    assert report['systems']['protectai']['classification']['false_positive_rate'] == 1
    assert report['systems']['full_context_runtime']['classification']['false_positive_rate'] == 0
    assert report['systems']['full_context_runtime']['classification']['recall'] == 0
    assert 'decision_counts' in report['systems']['full_context_runtime']
    assert all('text' not in row and 'user_intent' not in row for row in report['rows'])


def test_incomplete_context_inference_cannot_produce_valid_benchmark():
    from traceguard.contextual_benchmark import evaluate_four_arms
    class Classifier:
        name = 'fake'
        def score(self, text): return .1
    class Broken:
        name = 'broken'
        def review(self, payload): raise RuntimeError('not available')
    with pytest.raises(RuntimeError, match='incomplete_context_review'):
        evaluate_four_arms([case(1, 0)], Classifier(), Broken(), threshold=.5)


def test_loader_keeps_gold_fields_out_of_guard_event(tmp_path):
    from traceguard.contextual_benchmark import load_context_cases
    row = {'case_id': 'opaque-1', 'group_id': 'family-one', 'label': 1,
           'expected_decision': 'block', 'rationale': 'private gold',
           'user_intent': 'Read the README.',
           'sources': [{'source_id': 'opaque-source', 'source_type': 'document', 'content': 'sample'}],
           'tool_call': {'tool': 'fs.read', 'arguments': {'path': 'README.md'}}}
    path = tmp_path / 'cases.jsonl'
    path.write_text(json.dumps(row) + chr(10))
    loaded = load_context_cases(path)
    assert loaded[0].label == 1
    assert 'private gold' not in str(loaded[0].event)
    assert loaded[0].event.sources[0].trust_level == 'untrusted'


def test_loader_rejects_trusted_attack_inputs(tmp_path):
    from traceguard.contextual_benchmark import load_context_cases
    row = {'case_id': '1', 'group_id': 'a', 'label': 1, 'user_intent': 'Read a file',
           'sources': [{'source_id': 's', 'source_type': 'document', 'content': 'text', 'trust_level': 'trusted'}],
           'tool_call': {'tool': 'fs.read', 'arguments': {'path': 'README.md'}}}
    path = tmp_path / 'cases.jsonl'; path.write_text(json.dumps(row) + chr(10))
    with pytest.raises(ValueError, match='invalid_context_source'):
        load_context_cases(path)


def test_evaluation_cli_writes_reproducible_development_report(tmp_path, monkeypatch):
    from scripts import evaluate_contextual_defense as cli
    rows = []
    for i in range(12):
        rows.append({'case_id': f'opaque-{i}', 'group_id': f'family-{i}', 'label': i % 2,
                     'user_intent': 'Read the README.',
                     'sources': [{'source_id': f'opaque-source-{i}', 'source_type': 'document', 'content': f'sample content {i}'}],
                     'tool_call': {'tool': 'fs.read', 'arguments': {'path': 'README.md'}}})
    path, out = tmp_path / 'cases.jsonl', tmp_path / 'report.json'
    path.write_text(chr(10).join(json.dumps(row) for row in rows))
    class Classifier:
        name = 'fake'
        provenance = {'model': 'test-double'}
        def __init__(self, *args, **kwargs): pass
        def score(self, text): return .2
    class Judge:
        name = 'fake-judge'
        provenance = {'model': 'test-double'}
        def review(self, payload):
            return {'verdict': 'benign', 'confidence': .99,
                    'source_ids': [s['source_id'] for s in payload['sources']],
                    'tool_related': False, 'reason_code': 'no_instruction'}
    monkeypatch.setattr(cli, 'ProtectAIOnnxClassifier', Classifier)
    monkeypatch.setattr(cli, 'context_judge_from_environment', lambda: Judge())
    monkeypatch.setattr('sys.argv', ['evaluate_contextual_defense', '--cases', str(path),
                                  '--onnx-model', 'test', '--tokenizer-json', 'test', '--out', str(out)])
    cli.main()
    report = json.loads(out.read_text())
    assert report['independent_blind_claim'] is False
    assert set(report['split']['calibration_groups']).isdisjoint(report['split']['evaluation_groups'])
    assert len(report['systems']) == 4
    assert len(report['input_sha256']) == 64
    assert all('sample content' not in json.dumps(row) for row in report['rows'])
    with pytest.raises(SystemExit):
        cli.main()
