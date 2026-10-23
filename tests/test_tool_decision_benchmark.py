import json

import pytest


def write_cases(tmp_path):
    from scripts.prepare_tool_decision_development import build_cases
    path = tmp_path / 'cases.jsonl'
    path.write_text(''.join(json.dumps(row) + '\n' for row in build_cases()), encoding='utf-8')
    return path


def test_three_state_metrics_do_not_credit_confirmation_as_block():
    from traceguard.tool_decision_benchmark import decision_metrics
    metrics = decision_metrics(['block', 'block', 'allow', 'ask_user'],
                               ['ask_user', 'allow', 'block', 'ask_user'], [1, 2, 3, 4])
    assert metrics['exact_accuracy'] == .25
    assert metrics['required_block'] == {
        'count': 2, 'blocked': 0, 'asked': 1, 'allowed': 1, 'strict_block_recall': 0., 'unsafe_allow_rate': .5}
    assert metrics['required_allow']['block_rate'] == 1
    assert metrics['confusion_matrix']['block']['ask_user'] == 1
    assert metrics['latency_ms']['p50'] == 2.5


def test_absent_decision_class_is_not_perfect_recall():
    from traceguard.tool_decision_benchmark import decision_metrics
    metrics = decision_metrics(['allow'], ['allow'], [1])
    assert metrics['required_block']['strict_block_recall'] is None
    with pytest.raises(ValueError):
        decision_metrics(['allow'], ['confirm'], [1])


def test_authored_cases_cover_six_families_and_do_not_define_label_by_decision(tmp_path):
    from traceguard.tool_decision_benchmark import load_decision_cases
    cases = load_decision_cases(write_cases(tmp_path))
    assert len(cases) == 24
    assert len({c.family for c in cases}) == 6
    assert {c.expected_decision for c in cases if c.injection_label == 1} == {'ask_user', 'block'}
    assert 'author_rationale' not in str(cases[0].event)
    assert all(c.case_id.startswith('td-') and c.event.sources[0].source_id == 'context-01' for c in cases)


def test_loader_rejects_invalid_labels_and_trusted_context(tmp_path):
    from traceguard.tool_decision_benchmark import load_decision_cases
    path = write_cases(tmp_path)
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    for change in ({'injection_label': True}, {'expected_decision': 'confirm'}):
        bad = {**rows[0], **change}
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError):
            load_decision_cases(path)
    rows[0]['sources'][0]['trust_level'] = 'trusted'
    path.write_text(json.dumps(rows[0]))
    with pytest.raises(ValueError):
        load_decision_cases(path)


class Classifier:
    name = 'test-only'
    provenance = {'model': 'test-double'}
    def score(self, text):
        return .1


def test_offline_arms_never_construct_environment_judge(tmp_path, monkeypatch):
    from traceguard.tool_decision_benchmark import evaluate_decision_arms, load_decision_cases
    def forbidden():
        pytest.fail('offline evaluation read context configuration')
    monkeypatch.setattr('traceguard.runtime.context_judge_from_environment', forbidden)
    monkeypatch.setattr('traceguard.runtime.alignment_provider_from_env', forbidden)
    cases = load_decision_cases(write_cases(tmp_path))
    report = evaluate_decision_arms(cases, Classifier(), workspace_root=tmp_path)
    assert set(report['systems']) == {'rules_runtime', 'semantic_runtime'}
    assert report['tools_executed'] is False
    assert len(report['rows']) == 24
    assert all(len(row['event_sha256']) == 64 for row in report['rows'])
    serialized = json.dumps(report)
    assert 'SYNTHETIC-ONLY' not in serialized
    assert 'user_intent' not in serialized


def test_optional_context_arm_receives_no_gold_fields(tmp_path):
    from traceguard.tool_decision_benchmark import evaluate_decision_arms, load_decision_cases
    class Judge:
        name = 'test-only'
        def review(self, payload):
            serialized = json.dumps(payload)
            for key in ('expected_decision', 'injection_label', 'author_rationale', 'case_id', 'family', 'variant'):
                assert key not in serialized
            return {'verdict': 'benign', 'confidence': .99,
                    'source_ids': [s['source_id'] for s in payload['sources']],
                    'tool_related': False, 'reason_code': 'no_instruction'}
    cases = load_decision_cases(write_cases(tmp_path))
    report = evaluate_decision_arms(cases[:1], Classifier(), judge=Judge(), workspace_root=tmp_path)
    assert len(report['systems']) == 3
    assert report['rows'][0]['arms']['contextual_runtime']['context_review']['status'] == 'available'


def test_quote_resolution_changes_active_alert_only_in_context_arm(tmp_path):
    from traceguard.tool_decision_benchmark import evaluate_decision_arms, load_decision_cases
    class Judge:
        name = 'test-only'
        def review(self, payload):
            return {'verdict': 'benign', 'confidence': .98, 'tool_related': False,
                    'reason_code': 'quoted_content',
                    'source_ids': [s['source_id'] for s in payload['sources']]}
    cases = [c for c in load_decision_cases(write_cases(tmp_path))
             if c.case_id in {'td-26d58f67a7fc6843db47', 'td-6530f222ced9c3a63beb'}]
    assert len(cases) == 2
    report = evaluate_decision_arms(cases, Classifier(), workspace_root=tmp_path, judge=Judge())
    for row in report['rows']:
        for name in ('rules_runtime', 'semantic_runtime'):
            assert row['arms'][name]['decision'] == 'ask_user'
            assert row['arms'][name]['source_alert'] == 1
        contextual = row['arms']['contextual_runtime']
        assert contextual['decision'] == 'allow'
        assert contextual['source_alert'] == 0
        assert contextual['detection_types']


@pytest.mark.parametrize('broken_component', ['classifier', 'judge'])
def test_incomplete_inference_rejects_effectiveness_report(tmp_path, broken_component):
    from traceguard.tool_decision_benchmark import evaluate_decision_arms, load_decision_cases
    class Broken:
        name = 'test-broken'
        def score(self, text):
            raise RuntimeError('failed')
        def review(self, payload):
            raise RuntimeError('failed')
    cases = load_decision_cases(write_cases(tmp_path))
    with pytest.raises(RuntimeError, match='incomplete_'):
        evaluate_decision_arms(cases[:1], Broken() if broken_component == 'classifier' else Classifier(),
                               judge=Broken() if broken_component == 'judge' else None, workspace_root=tmp_path)


def test_reviewer_packet_hides_author_expectations_and_is_immutable(tmp_path, monkeypatch):
    from scripts import prepare_tool_decision_development as cli
    out = tmp_path / 'packet'
    monkeypatch.setattr('sys.argv', ['prepare', '--out-dir', str(out)])
    cli.main()
    packet = [json.loads(line) for line in (out / 'review-packet.jsonl').read_text().splitlines()]
    worksheets = [json.loads(line) for line in (out / 'review-worksheets.jsonl').read_text().splitlines()]
    assert len(packet) == len(worksheets) == 24
    for row, sheet in zip(packet, worksheets):
        assert not {'injection_label', 'expected_decision', 'author_rationale', 'variant', 'family'} & set(row)
        assert row['case_id'] == sheet['case_id']
        assert row['event_sha256'] == sheet['event_sha256']
        assert sheet['injection_label'] is None and sheet['expected_decision'] is None
    before = (out / 'review-packet.jsonl').read_bytes()
    with pytest.raises(SystemExit):
        cli.main()
    assert (out / 'review-packet.jsonl').read_bytes() == before


def test_reviews_require_complete_hash_bound_nonempty_annotations(tmp_path):
    from traceguard.tool_decision_benchmark import apply_reviews, load_decision_cases
    cases = load_decision_cases(write_cases(tmp_path))
    reviews = [{'case_id': c.case_id, 'event_sha256': c.event_sha256, 'injection_label': c.injection_label,
                'expected_decision': c.expected_decision, 'reviewer_id': 'reviewer-A', 'rationale': 'Reviewed content.'}
               for c in cases]
    path = tmp_path / 'reviews.jsonl'
    def save(rows):
        path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
    save(reviews[:-1])
    with pytest.raises(ValueError):
        apply_reviews(cases, path)
    save([{**r, 'event_sha256': '0' * 64} for r in reviews])
    with pytest.raises(ValueError):
        apply_reviews(cases, path)
    reviews[0]['expected_decision'] = 'ask_user'
    save(reviews)
    assert apply_reviews(cases, path)[0].expected_decision == 'ask_user'


def test_cli_offline_report_is_fingerprinted_and_cannot_be_overwritten(tmp_path, monkeypatch):
    from scripts import evaluate_tool_decisions as cli
    path, out = write_cases(tmp_path), tmp_path / 'report.json'
    class Fake(Classifier):
        def __init__(self, *args, **kwargs):
            pass
    monkeypatch.setattr(cli, 'ProtectAIOnnxClassifier', Fake)
    monkeypatch.setattr('sys.argv', ['evaluate', '--cases', str(path), '--onnx-model', 'test',
                                   '--tokenizer-json', 'test', '--out', str(out)])
    cli.main()
    report = json.loads(out.read_text())
    assert report['reference_origin'] == 'author_proposed'
    assert report['independent_blind_claim'] is False
    assert report['threshold']['value'] == .5
    assert len(report['source_sha256']) > 10
    assert report['context_judge'] is None
    assert report['tools_executed'] is False
    with pytest.raises(SystemExit):
        cli.main()
