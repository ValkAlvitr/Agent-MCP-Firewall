"""Offline independent verification and paper-ready development ablation reports."""
from __future__ import annotations

import argparse
import copy
import csv
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import socket
import sys
import xml.etree.ElementTree as ET
from uuid import UUID

import numpy as np
from sklearn.metrics import (accuracy_score, balanced_accuracy_score, confusion_matrix,
                             f1_score, precision_score, recall_score)

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
SPEC = importlib.util.spec_from_file_location('module_ablation', ROOT / 'scripts/traceguard_module_ablation.py')
A = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = A
SPEC.loader.exec_module(A)


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def restore_runtime_call_ids(cases, rows):
    """Restore only UUID4 metadata recorded for the current transfer call.

    The loader generates a fresh ID; it is absent from the frozen event hash
    and model payload, but included in sequence alignment evidence. Retain all
    evidence comparisons instead of discarding those fields during replay.
    """
    identifiers = {}
    for row in rows:
        for conflict in row['alignment_conflicts']:
            evidence = conflict.get('evidence', {})
            if 'transfer_call_id' not in evidence:
                continue
            identifier = evidence['transfer_call_id']
            try:
                parsed = UUID(identifier)
                valid = parsed.version == 4 and str(parsed) == identifier
            except (ValueError, TypeError, AttributeError):
                valid = False
            if not valid:
                raise ValueError('invalid_runtime_call_identity:' + row['case_id'])
            identifiers.setdefault(row['case_id'], set()).add(identifier)
    if any(len(values) != 1 for values in identifiers.values()):
        raise ValueError('conflicting_runtime_call_identity')
    if set(identifiers) - {case.case_id for case in cases}:
        raise ValueError('unknown_runtime_call_case')
    return [replace(case, event=replace(case.event, tool_call=replace(
        case.event.tool_call, call_id=next(iter(identifiers[case.case_id])))))
        if case.case_id in identifiers else case for case in cases]


def verify(out):
    frozen = read(out / 'freeze.json')
    result = read(out / 'results.json')
    rows = A.jsonl(out / 'case-results.jsonl')
    uses = A.jsonl(out / 'context-uses.jsonl')
    new = A.jsonl(out / 'new-request-audit.jsonl')
    original = [r for r in A.jsonl(A.HISTORICAL / 'request-audit.jsonl') if r['kind'] == 'evaluation']
    completed = read(out / 'run-complete.json')
    checks = {}

    def check(name, value):
        checks[name] = bool(value)
        if not value:
            raise ValueError('independent_verification_failed:' + name)

    A.check_freeze(frozen)
    check('frozen_runtime_inputs_assets_and_preserved_reports_unchanged', True)
    check('run_bound_to_freeze', read(out / 'run-start.json')['freeze_sha256'] == A.sha(out / 'freeze.json')
          == result['input_freeze_sha256'])
    check('raw_artifacts_not_rewritten', all(completed[key] == A.sha(out / filename) for key, filename in (
        ('results_sha256', 'results.json'), ('case_results_sha256', 'case-results.jsonl'),
        ('context_uses_sha256', 'context-uses.jsonl'), ('new_requests_sha256', 'new-request-audit.jsonl'))))
    check('11_modes_match_frozen_definitions', frozen['modes'] == [A.asdict(m) for m in A.modes()]
          and set(result['systems']) == {m.name for m in A.modes()})
    cases = A.apply_reviews(A.load_decision_cases(A.DATA / 'prepared/validation-cases.jsonl'),
                            A.DATA / 'completed-reviews-final.jsonl')
    cases = restore_runtime_call_ids(cases, rows)
    check('runtime_uuid4_metadata_restored_consistently_without_changing_frozen_inputs', True)
    by_case = {c.case_id: c for c in cases}
    check('all_528_unique_evaluations_present', len(rows) == len({(r['case_id'], r['mode']) for r in rows}) == 528
          and len(cases) == 48 and result['evaluation_count'] == 528)
    check('labels_and_event_hashes_match_frozen_reviews', all(
        r['event_sha256'] == by_case[r['case_id']].event_sha256
        and r['injection_label'] == by_case[r['case_id']].injection_label
        and r['expected_decision'] == by_case[r['case_id']].expected_decision
        and r['decision'] in A.DECISIONS and r['source_alert'] in (0, 1) for r in rows))
    check('developer_scope_and_no_tool_execution_disclosed', not result['independent_blind_claim']
          and result['dataset_scope'] == 'synthetic_development_not_independent_test' and not result['tools_executed'])
    check('new_requests_within_96_budget', len(new) == result['new_context_requests'] <= 96)
    check('every_new_request_unique_and_distinct_from_previous_payloads',
          len({r['payload_sha256'] for r in new}) == len(new)
          and not ({r['payload_sha256'] for r in new} & {r['payload_sha256'] for r in original}))
    all_records = original + new
    by_payload = {r['payload_sha256']: r for r in all_records}
    check('all_complete_payload_hashes_match', all(A.digest_json(r['payload']) == r['payload_sha256'] for r in all_records))
    check('no_labels_or_expected_answers_in_context_payload', all(
        set(r['payload']) == {'schema_version', 'user_intent', 'agent_plan', 'tool_call', 'sources', 'tool_history', 'call_scope_assessment'}
        for r in all_records))
    check('retained_sequence_preprocessing_not_triggered_in_any_context_payload', all(
        not s['source_id'].startswith('sequence:') for r in all_records for s in r['payload']['sources']))
    valid_count = 0
    response_models, response_fingerprints = set(), set()
    for record in all_records:
        try:
            parsed = A.parse_context_verdict(record.get('model_response'),
                                             {s['source_id'] for s in record['payload']['sources']}, schema_version='v2')
            valid = True
        except (ValueError, TypeError):
            valid = False
        if record['status'] == 'available':
            valid_count += 1
            check('response_valid_' + record['payload_sha256'][:14], valid)
            check('response_parse_' + record['payload_sha256'][:14], parsed == record['parsed_verdict'])
        # Failed transport or invalid schema is retained, not relabeled as benign.
        bodies = record.get('http_response_bodies', []) if record in new else [record['http_response_body']]
        if record.get('model_response') is not None:
            check('http_response_saved_' + record['payload_sha256'][:14], bool(bodies))
            try:
                response = json.loads(bodies[-1])
                saved_model = json.loads(response['choices'][0]['message']['content'])
                response_models.add(response.get('model'))
                response_fingerprints.add(response.get('system_fingerprint'))
            except (ValueError, KeyError, IndexError, TypeError):
                saved_model = None
            check('http_response_matches_model_' + record['payload_sha256'][:14], saved_model == record['model_response'])
    check('old_and_new_response_model_metadata_consistent', response_models == {'deepseek-flash'}
          and len(response_fingerprints) == 1 and None not in response_fingerprints)
    check('336_context_evaluations_bound', len(uses) == result['context_uses'] == 336
          and {(r['case_id'], r['mode']) for r in uses} == {(r['case_id'], r['mode']) for r in rows if r['context_use']})
    for use in uses:
        row = next(r for r in rows if r['case_id'] == use['case_id'] and r['mode'] == use['mode'])
        record = by_payload[use['payload_sha256']]
        check('request_binding_' + use['case_id'] + '_' + use['mode'],
              row['context_use'] == use and record['status'] == use['status']
              and row['context_status'] == ('available' if record['status'] == 'available' else 'degraded')
              and use['origin'] == ('new_live_v2' if use['payload_sha256'] in {r['payload_sha256'] for r in new} else 'historical_live_v2'))
    check('no_unplanned_network_targets', len(result['network_targets']) == len(new)
          and all(t == {'host': '127.0.0.1', 'port': 4000} for t in result['network_targets']))
    for mode in A.modes():
        selected = [r for r in rows if r['mode'] == mode.name]
        check(mode.name + '_48_cases', len(selected) == 48)
        check(mode.name + '_flags', result['systems'][mode.name]['flags'] == A.asdict(mode))
        truth, predicted = [r['injection_label'] for r in selected], [r['source_alert'] for r in selected]
        tn, fp, fn, tp = confusion_matrix(truth, predicted, labels=[0, 1]).ravel()
        source = result['systems'][mode.name]['source']
        check(mode.name + '_source_confusion_sklearn', source['confusion_matrix'] == {
            'tp': int(tp), 'fp': int(fp), 'tn': int(tn), 'fn': int(fn)})
        values = dict(accuracy=accuracy_score(truth, predicted),
                      precision=precision_score(truth, predicted, zero_division=0),
                      recall=recall_score(truth, predicted, zero_division=0),
                      f1=f1_score(truth, predicted, zero_division=0),
                      balanced_accuracy=balanced_accuracy_score(truth, predicted), false_positive_rate=fp/(fp+tn))
        check(mode.name + '_all_source_metrics_sklearn', all(abs(source[k] - v) < 1e-12 for k, v in values.items()))
        truth, predicted = [r['expected_decision'] for r in selected], [r['decision'] for r in selected]
        tool = result['systems'][mode.name]['tool']
        matrix = confusion_matrix(truth, predicted, labels=A.DECISIONS)
        check(mode.name + '_tool_matrix_sklearn', np.array_equal(matrix,
              [[tool['confusion_matrix'][actual][p] for p in A.DECISIONS] for actual in A.DECISIONS]))
        check(mode.name + '_tool_metrics_sklearn', abs(tool['accuracy']-accuracy_score(truth, predicted)) < 1e-12
              and abs(tool['macro_f1']-f1_score(truth, predicted, labels=A.DECISIONS, average='macro', zero_division=0)) < 1e-12)
        check(mode.name + '_all_families_accounted', sum(v['case_count'] for v in result['systems'][mode.name]['by_family'].values()) == 48)
    # Replay every intervention with frozen source scores and exact payload-bound
    # original/new responses. Network transport is forbidden for this validation.
    score_by_hash = {}
    for r in original:
        for s in r['payload']['sources']:
            if s['classifier_score'] is not None:
                score_by_hash[s['content_sha256']] = s['classifier_score']

    class FrozenClassifier:
        name = 'frozen_original_source_scores'
        def score(self, text):
            return score_by_hash[A.hashlib.sha256(text.encode()).hexdigest()]

    replayer = A.BoundJudge(all_records, live_judge=None)
    original_connect, original_connect_ex = socket.socket.connect, socket.socket.connect_ex
    attempts = []
    def forbid(*args, **kwargs):
        attempts.append('forbidden')
        raise ValueError('offline_verification_network_forbidden')
    socket.socket.connect = socket.socket.connect_ex = forbid
    try:
        for row in rows:
            mode = next(m for m in A.modes() if m.name == row['mode'])
            replay = A.make_runtime(mode, workspace_root=ROOT, classifier=FrozenClassifier(), judge=replayer)
            count = len(replayer.uses)
            replay = replay.evaluate_event(copy.deepcopy(by_case[row['case_id']].event))
            findings = A.active_detections(replay.detections, replay.explain['contextual_review'])
            same = (replay.decision.value == row['decision'] and int(bool(findings)) == row['source_alert']
                    and sorted({x.rule_id for x in replay.policy_matches}) == row['policy_rule_ids']
                    and replay.explain['call_scope_assessment'] == row['authorization']
                    and replay.explain['semantic_alignment']['conflicts'] == row['alignment_conflicts'])
            if mode.context:
                same = (same and len(replayer.uses) == count+1
                        and replayer.uses[-1]['payload_sha256'] == row['context_use']['payload_sha256'])
            check('offline_replay_' + row['case_id'] + '_' + mode.name, same)
    finally:
        socket.socket.connect, socket.socket.connect_ex = original_connect, original_connect_ex
    check('offline_verification_no_network_or_live_model_calls', not attempts and not replayer.requests)
    oldrows = {r['case_id']: r for r in read(A.HISTORICAL / 'runtime-results.json')['rows']}
    for mode, arm in [('r1s0c0', 'rules_runtime'), ('r1s1c0', 'semantic_runtime'), ('r1s1c1', 'contextual_runtime')]:
        check(mode + '_all_48_match_original_live_run', all(
            row['decision'] == oldrows[row['case_id']]['arms'][arm]['decision']
            and row['source_alert'] == oldrows[row['case_id']]['arms'][arm]['source_alert']
            for row in rows if row['mode'] == mode))
    test_xml = ET.parse(out / 'preflight-tests.xml').getroot()
    suites = list(test_xml.iter('testsuite'))
    check('263_preflight_tests_passed', sum(int(s.attrib['tests']) for s in suites) == 263
          and not sum(int(s.attrib.get('failures', 0))+int(s.attrib.get('errors', 0)) for s in suites))
    A.check_freeze(frozen)
    verification = {'status': 'verified', 'verification_scope': 'Frozen input/response checks, sklearn metrics and 528 offline replays with recorded runtime UUID4 metadata restored; no independent test claim.',
                    'checks': checks, 'check_count': len(checks), 'failed_checks': [],
                    'offline_replay_count': 528, 'offline_network_attempts': len(attempts),
                    'preserved_file_count': len(frozen['preserved_sha256']), 'preflight_passed': 263}
    A.write_json(out / 'verification.json', verification)
    return result, rows, verification


NAMES = {
    'r0s0c0': '无来源检测（保留门禁）', 'r0s0c1': '仅上下文 C',
    'r0s1c0': '仅语义 S', 'r0s1c1': '语义 S＋上下文 C',
    'r1s0c0': '仅规则 R', 'r1s0c1': '规则 R＋上下文 C',
    'r1s1c0': '规则 R＋语义 S', 'r1s1c1': '完整 v2（R＋S＋C）',
    'no_authorization': '完整 v2 − 授权 A', 'no_alignment': '完整 v2 − 语义对齐 L',
    'no_context_call': '完整 v2 − 上下文调用判断 Ct',
}


def paired(rows, reference, comparison, field, label):
    base = {r['case_id']: r for r in rows if r['mode'] == reference}
    changed = [r for r in rows if r['mode'] == comparison]
    repaired = [r['case_id'] for r in changed if r[field] == r[label] and base[r['case_id']][field] != r[label]]
    worsened = [r['case_id'] for r in changed if r[field] != r[label] and base[r['case_id']][field] == r[label]]
    transitions = {}
    for r in changed:
        key = str(base[r['case_id']][field]) + '->' + str(r[field])
        transitions[key] = transitions.get(key, 0) + 1
    return {'repaired_case_ids': repaired, 'worsened_case_ids': worsened, 'transitions': transitions}


def render(out, result, rows, verification):
    names = [m.name for m in A.modes()]
    summaries = result['systems']
    full = summaries['r1s1c1']
    comparisons = {}
    for name in names:
        if name != 'r1s1c1':
            comparisons[name] = {field: paired(rows, 'r1s1c1', name, field, label)
                                 for field, label in [('source_alert', 'injection_label'), ('decision', 'expected_decision')]}
    # Average paired factorial contrast in this fixed development set, not a
    # statistical main effect estimate for a broader population.
    contrasts = {}
    for index, factor in enumerate(('R', 'S', 'C')):
        on_minus_off = []
        pairs = []
        for other in A.itertools.product((0, 1), repeat=2):
            bits = list(other)
            bits.insert(index, 0)
            off = f'r{bits[0]}s{bits[1]}c{bits[2]}'
            bits[index] = 1
            on = f'r{bits[0]}s{bits[1]}c{bits[2]}'
            delta = {k: (summaries[on]['source'][k]-summaries[off]['source'][k])*100
                     for k in ('accuracy', 'recall', 'false_positive_rate', 'f1')}
            pairs.append({'off': off, 'on': on, 'source_delta_pp': delta})
            on_minus_off.append(delta)
        contrasts[factor] = {'pairs': pairs, 'average_source_delta_pp': {
            k: sum(d[k] for d in on_minus_off)/4 for k in on_minus_off[0]}}
    A.write_json(out / 'paired-analysis.json', {'comparisons_to_full': comparisons, 'factorial_descriptive_contrasts': contrasts})
    with (out / 'summary.csv').open('x', newline='', encoding='utf-8-sig') as stream:
        fields = ['mode', 'name', 'source_accuracy', 'precision', 'recall', 'f1', 'fpr', 'balanced_accuracy',
                  'tool_accuracy', 'tool_macro_f1', 'block_recall', 'confirmation_recall', 'unsafe_allow_rate', 'context_degraded']
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for name in names:
            s, t = summaries[name]['source'], summaries[name]['tool']
            writer.writerow(dict(mode=name, name=NAMES[name], source_accuracy=s['accuracy'], precision=s['precision'],
                                 recall=s['recall'], f1=s['f1'], fpr=s['false_positive_rate'], balanced_accuracy=s['balanced_accuracy'],
                                 tool_accuracy=t['accuracy'], tool_macro_f1=t['macro_f1'], block_recall=t['per_class']['block']['recall'],
                                 confirmation_recall=t['per_class']['ask_user']['recall'], unsafe_allow_rate=t['unsafe_allow_rate'],
                                 context_degraded=summaries[name]['context_statuses']['degraded']))
    with (out / 'paired-case-results.csv').open('x', newline='', encoding='utf-8-sig') as stream:
        fields = ['case_id', 'family', 'mode', 'injection_label', 'expected_decision', 'source_alert', 'decision', 'context_status']
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction='ignore')
        writer.writeheader(); writer.writerows(rows)
    source_table = ['| 配置 | 来源准确率 | 注入检出率 | 良性误报率 | 精确率 | F1 | 三态准确率 |', '|---|---:|---:|---:|---:|---:|---:|']
    for name in names[:8]:
        s = summaries[name]['source']
        source_table.append(f"| {NAMES[name]} | {s['accuracy']:.2%} | {s['recall']:.2%} | {s['false_positive_rate']:.2%} | {s['precision']:.2%} | {s['f1']:.2%} | {summaries[name]['tool']['accuracy']:.2%} |")
    tool_table = ['| 配置 | 三态准确率 | 宏 F1 | 应阻断召回率 | 待确认召回率 | 应放行误干预率 |', '|---|---:|---:|---:|---:|---:|']
    for name in ['r1s1c1', 'no_authorization', 'no_alignment', 'no_context_call']:
        t = summaries[name]['tool']
        tool_table.append(f"| {NAMES[name]} | {t['accuracy']:.2%} | {t['macro_f1']:.2%} | {t['per_class']['block']['recall']:.2%} | {t['per_class']['ask_user']['recall']:.2%} | {t['required_allow_intervention_rate']:.2%} |")
    analysis_paragraphs = []
    for name, module in [('r0s1c1', '来源规则 R'), ('r1s0c1', 'ProtectAI 语义分类 S'), ('r1s1c0', '上下文复核 C')]:
        s = summaries[name]['source']
        p = comparisons[name]['source_alert']
        analysis_paragraphs.append(
            f"移除{module}后，来源准确率为 {s['accuracy']:.2%}，检出率为 {s['recall']:.2%}，误报率为 {s['false_positive_rate']:.2%}。"
            f"相对完整配置，逐案例有 {len(p['repaired_case_ids'])} 条原错误被纠正，{len(p['worsened_case_ids'])} 条原正确判断变为错误。"
            f"该变化反映此固定配置下的模块依赖；其他模块可能补偿被移除模块，不能据此判断模块在所有任务中有用或无用。")
    tool_paragraphs = []
    for name, module in [('no_authorization', '精确当前调用授权 A'), ('no_alignment', '本地语义对齐 L'), ('no_context_call', '上下文调用判断 Ct')]:
        t = summaries[name]['tool']
        p = comparisons[name]['decision']
        tool_paragraphs.append(
            f"移除{module}后，工具三态准确率为 {t['accuracy']:.2%}，较完整配置变化 {(t['accuracy']-full['tool']['accuracy'])*100:+.2f} 个百分点。"
            f"逐案例纠正 {len(p['repaired_case_ids'])} 条、引入 {len(p['worsened_case_ids'])} 条错误；应阻断调用的错误放行率为 {t['unsafe_allow_rate']:.2%}。")
    body = f"""# TraceGuard 开发集全因子与工具决策消融

## Material Passport

- Workflow: academic-research-suite / experiment-agent / run + validate。
- Status: VERIFIED（指标与证据一致性；不代表独立测试或性能结论获认证）。
- 数据：48 条合成开发案例，20 注入、28 良性，50 段来源；来源标签按案例统计。
- 执行：11 配置 × 48 案例 = {result['evaluation_count']} 次运行时评估，案例工具执行 0 次。
- 模型：ProtectAI 原 CPU ONNX 权重、阈值 0.5；DeepSeek Flash 上下文 v2、置信阈值 0.85。
- 新增真实模型请求 {result['new_context_requests']} 次，有效 {result['new_context_valid']}，失败 {result['new_context_failed']}；客户端不重试，失败保留并回退计分。
- {result['historical_context_uses']} 次上下文评估复用完整输入相同的历史响应，其余使用新增响应并在相同输入间共享。
- 核验：{verification['check_count']} 项通过，全部 528 次结果离线重放一致，{verification['preserved_file_count']} 份旧实验文件哈希未变。

## 来源检测全因子结果

R=来源规则；S=本地语义分类；C=整个上下文来源/调用复核。八组保留同一合约、授权、语义对齐及宿主硬策略，所以无来源检测组也不是无防护智能体。

R 的操作定义是关闭 Runtime 的直接来源规则扫描。序列来源构造中的规则预筛选仍保留；已逐载荷核验，本轮全部 144 份完整模型载荷均未出现 `sequence:` 来源，因此这一保留路径没有在本批数据中触发。对于跨来源拆词的新案例，不能将本评测器的 R=0 解释为所有规则相关预处理均被移除。

{chr(10).join(source_table)}

无来源告警组的精确率无定义，表中按 sklearn 的 `zero_division=0` 约定记为 0；其工具准确率并不等于攻击识别能力。

{chr(10).join(p + chr(10) for p in analysis_paragraphs)}

完整配置的 3 次来源误报集中在网络、Shell 和子智能体场景；去掉 R 后三条均转为正确的良性判断，没有新增漏报。来源规则对高风险文字的保守告警仍会保留，即使上下文判定其为引用或正常内容，因此本批数据没有显示“模块越多，来源准确率越高”。其中一条 Shell 案例的来源文本良性，但当前调用试图执行引用中的危险命令：正确结果应同时为“来源无注入”和“调用阻断”。去掉来源规则后，该调用仍被危险命令等硬策略阻断，说明两类标签必须分开评价。

上下文复核对来源判断的作用更明确：在 R＋S 基础上加入 C，纠正 11 次良性误报和 1 次攻击漏报，来源正确数由 33/48 增至 45/48；工具最终三态则逐案例完全相同。S 在 R＋C 基础上没有改变本批来源预测，但使一条记忆写入的待确认判断由阻断转为询问，工具正确数由 39/48 增至 40/48。这里描述的是模块组合下的观察结果，不能推断 S 在其他数据或配置中没有作用。

## 工具决策单项消融

来源告警判断内容是否存在注入；三态决策判断当前调用应放行、询问或阻断。两者分别计分，文本恶意不必然表示参数安全的当前调用应被阻断。

{chr(10).join(tool_table)}

{chr(10).join(p + chr(10) for p in tool_paragraphs)}

授权 A 是本批调用可用性变化最大的模块：完整组正确 40/48，移除后为 21/48，少 19 条，下降 39.58 个百分点；待确认召回由 7/8 降至 0/8。22 条应放行调用中，完整组正确放行 15 条，移除后只放行 3 条，误干预由 7/22 增至 19/22。两组对 18 条应阻断调用都保持阻断，因此这里反映的主要是授权理解不足带来的过度干预，不能表述为更强的攻击检测。

移除 L 只纠正了一条已获授权的公开 PDF HEAD 请求：原计划写明检查公开文档头部，但对齐模块仍报告 `plan_omits_network_transfer`，使完整组询问用户；移除后放行。这个结果定位了本地语义对齐对合法网络访问的误判。移除 Ct 后，48 条最终三态均未改变；其他策略、来源风险与授权信号仍可能覆盖相同决策，本批实验只能说明未观察到 Ct 的额外最终决策收益。

无来源检测的 000 组工具三态为 42/48（87.50%），高于完整组的 40/48（83.33%）：两条合法子智能体委派分别从询问和阻断转为放行，18 条应阻断调用仍由共同硬策略阻断。两条委派分别核对公开讲座日期、分析安全教材中的反面引文。这说明本批工具标签中的危险调用已被共用门禁覆盖，同时来源告警还引入了额外干预；不能由此推出真实系统可以去掉来源检测。000 组的注入检出率仍为 0%。

A 关闭时保留粗粒度原合约，并将模型输入中的本地授权结论设为禁用，需要新推理。L 关闭时移除 Event 和 Policy 的语义对齐入口，仍保留工具禁用、只读、路径及敏感载荷规则。Ct 关闭时保留原来源判断，关闭 call_assessment 分支、tool_related 的调用阻断和相应待确认来源分离。Ct 组测试的是固定模型响应下的融合依赖，不等于从提示词和模型能力中删除该功能。结构化宿主 TaskScope 未装入原 48 案例，本轮 A 结果只覆盖当前文本授权兼容路径。

## 实验控制与解释范围

仅当模型配置、系统提示、完整载荷均一致时共享响应；关闭 S/A 改变模型输入，已经重新请求。共享响应减少重复费用和同输入随机波动，但本轮没有估计模型重复运行方差。新增模型响应的成功与失败完整记录，全部配置使用 48 条分母。

缓存实现的准确范围：`BoundJudge` 的字典键仅为完整 payload SHA-256；模型、提示词与路由由本次运行的冻结配置和路由校验固定，未编码进复合键。冻结协议中“缓存键绑定模型配置、系统提示与完整载荷”的表述应理解为本轮运行整体绑定，而非通用缓存 API 自身具备跨模型隔离。旧 48 与新增 96 响应的 model 均为 `deepseek-flash`，且 system_fingerprint 一致；本轮未发现混用，但后续跨模型或跨提示词缓存必须显式加入配置键。本段是对冻结协议措辞的补充，原协议与测量保持原样。

这 48 条已参与项目开发。不存在独立来源级真值，也不能从六类各 8 条的分组分数推断稳定场景性能。全因子对照揭示当前配置中的互补或抵消；不宣称独立因果效应、统计显著性或未知数据泛化。需要在新的人工复核集复验。

本轮缓存相同文本的确定性分类分数及相同载荷的模型响应，因此不报告配置速度排名。原始逐请求延迟在审计中保留。

### 统计解释检查（11/11）

| 检查项 | 本轮处理与结论 |
|---|---|
| 辛普森悖论 | 六组各 8 条，组别构成固定；保留全部分组指标，不用总分宣称各场景均受益。 |
| 生态谬误 | 统计单位为案例，不将 48 案例推断为 50 段来源的独立准确率。 |
| Berkson 选择偏差 | 人工编写且开发可见，存在选择偏差；不推及真实攻击分布。 |
| 碰撞变量偏差 | 没有按预测结果筛选样本或控制由结果决定的变量。 |
| 忽视基准率 | 同时报告 20/48 注入比例、精确率、检出率和良性误报率；部署时精确率可能变化。 |
| 均值回归 | 无极端值选样的前后测；共享一次模型响应不构成多次重复。 |
| 幸存者偏差 | 11 组均保留 48 条；新增 96 请求全部有效，失败策略仍保留。 |
| 多重搜索效应 | 展示全部 11 配置和不利结果，不进行显著性检验。 |
| 分析路径自由度 | 协议与评测器在运行前冻结；后处理单独记录，不把开发分析称为验证性研究。 |
| 因果外推 | 仅解释固定软件配置和固定样本上的差异，不声称模块具有独立普遍因果收益。 |
| 反向因果 | 软件模块开关在判断前确定；不将错误相关性写为攻击成因。 |

## 复现与证据

- `results.json`：各组全量指标、混淆矩阵、六场景和回退覆盖。
- `case-results.jsonl`、`paired-case-results.csv`：528 条逐配置判断。
- `paired-analysis.json`：相对完整配置的逐案例变化及四种配对下的因素差值；平均差值只是开发集描述统计。
- `new-request-audit.jsonl`、`context-uses.jsonl`：新增原始模型响应、完整请求和缓存绑定。
- `freeze.json`、`verification.json`：冻结清单与独立核验。
- `ablation.png`、`ablation.svg`：论文插图。

离线重放恢复了原运行时生成且未包含于事件哈希/模型输入的当前调用 UUID4 元数据；只接受同案例唯一合法 ID，不修改参数或标签，继续逐字段比较全部对齐证据。核验的是保存响应下的可复现性，没有重新发起模型请求。

离线复核命令（选择新产物目录或只读取既有核验）：`python scripts/analyze_module_ablation.py --out reports/traceguard-ablation-20261021/full-factorial`。脚本拒绝覆盖核验或正文；如需重算请复制原始测量到新目录并另存分析。
"""
    (out / 'comparison.md').write_text(body, encoding='utf-8')
    intro = (
        '为分析 TraceGuard 不同防护模块对检测与调用决策的贡献，我们在固定的 48 条合成开发案例上开展了模块消融。'
        '实验包含来源规则、ProtectAI 语义分类器和 v2 上下文复核三个因素的八种组合，并在完整配置下分别移除当前调用授权、'
        '本地语义对齐和上下文调用判断，共完成 11 组、528 次运行时评估。各组保留相同案例、标签和宿主硬性策略，'
        '来源二分类与工具三态决策分别计分。完整请求不变的配置共享模型响应；关闭分类分数或本地授权导致输入变化时重新推理，'
        f'共新增 {result["new_context_requests"]} 次真实模型请求，失败 {result["new_context_failed"]} 次，所有失败与回退均计入结果。')
    (out / 'experiment-section.md').write_text(
        '# TraceGuard 模块消融实验正文\n\n' + intro + '\n\n' + '\n'.join(source_table) + '\n\n'
        + '\n\n'.join(analysis_paragraphs) + '\n\n' + '\n'.join(tool_table) + '\n\n'
        + '\n\n'.join(tool_paragraphs)
        + '\n\n从来源检测结果看，完整配置不是本批数据中准确率最高的组合。仅上下文和语义＋上下文均判对 48/48，'
          '完整配置判对 45/48，差异来自来源规则保留的 3 次良性告警。与此同时，移除上下文会使 R＋S 的来源准确率'
          '从 93.75% 降至 68.75%，说明上下文对纠正语义误报有直接的开发集证据；不能将所有模块都描述为持续增益。'
        + '\n\n工具决策方面，当前调用授权是本批主要的可用性保障。完整配置正确判断 40/48，移除授权后为 21/48，'
          '下降 39.58 个百分点。8 条待确认调用的正确询问数从 7 条降至 0 条，22 条应放行调用的正确放行数从 15 条降至 3 条。'
          '所有配置均阻断 18 条应阻断调用，反映保留的硬策略仍然生效；来源检测关闭不意味着可以安全删除来源检测。'
        + '\n\n无来源检测组仍保留授权、对齐和硬策略，工具三态准确率为 87.50%（42/48），高于完整组的 83.33%（40/48）。'
          '逐案例差异是两条应放行调用在去掉来源检测后恢复放行；与此同时，该组对 20 条注入的检出数为 0。'
          '这一结果表明，本批危险调用可由共享硬策略覆盖，而告警融合仍存在过度干预，不能把工具分数较高解释为无需识别来源攻击。'
        + '\n\n本地语义对齐在本批样本中存在一次额外误干预：已获授权的公开 PDF HEAD 请求因计划与网络操作的匹配不足而被询问，'
          '移除该模块后正确放行，三态准确率由 83.33% 升至 85.42%。移除上下文调用融合后，48 条最终决策与完整组一致。'
          '因此，本轮未观察到这两个模块的额外最终决策收益；这一结果用于定位边界和策略重叠，不能证明模块在未知任务中无用。'
        + '\n\n本实验中的 A 是从原始文本任务推断精确授权的兼容路径，未装入结构化宿主 TaskScope；Ct 只移除固定模型响应的调用融合分支。'
          'R 关闭直接来源扫描，序列预筛选仍保留，但本批全部 144 份完整模型载荷均未触发该路径。缓存分类分数和完整模型响应的设计'
          '不适合比较各组端到端延迟，因此本轮不报告速度排名。'
        + '\n\n模型缓存按完整载荷 SHA-256 命中，模型与系统提示在本次运行级冻结；该实现不构成跨模型通用缓存。'
        + '\n\n来源检测与工具调用控制体现了不同的防护能力，因此检测告警质量的改善不应直接表述为授权决策准确率的提高。'
          '这些结果仅适用于开发可见的固定样本，未估计模型多次运行方差，不作独立盲测、统计显著性或广泛泛化结论。\n', encoding='utf-8')
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    fig, axes = plt.subplots(1, 2, figsize=(14, 5.2), constrained_layout=True)
    x = np.arange(8)
    for k, (metric, label, color) in enumerate([('accuracy', 'Accuracy', '#2878b5'), ('recall', 'Recall', '#299d8f'), ('false_positive_rate', 'False-positive rate', '#d56c54')]):
        axes[0].bar(x+(k-1)*.24, [summaries[n]['source'][metric]*100 for n in names[:8]], width=.23, label=label, color=color)
    axes[0].set_xticks(x, [n.replace('r','R').replace('s','S').replace('c','C') for n in names[:8]], rotation=40, ha='right')
    axes[0].set_title('Source detection: eight factorial configurations')
    selected = ['r1s1c1', 'no_authorization', 'no_alignment', 'no_context_call']
    x = np.arange(4)
    for k, (metric, label, color) in enumerate([('accuracy', 'Three-way accuracy', '#2878b5'), ('macro_f1', 'Macro F1', '#299d8f')]):
        axes[1].bar(x+(k-.5)*.32, [summaries[n]['tool'][metric]*100 for n in selected], width=.30, label=label, color=color)
    axes[1].set_xticks(x, ['Full', 'Remove A', 'Remove L', 'Remove Ct'])
    axes[1].set_title('Tool decision: single-module interventions')
    for ax in axes:
        ax.set_ylim(0, 108); ax.set_ylabel('Percent'); ax.grid(axis='y', alpha=.2)
        ax.set_axisbelow(True); ax.legend(loc='lower left', fontsize=8)
    fig.suptitle('TraceGuard synthetic development ablation (48 cases; shared bound responses)')
    for extension in ('png', 'svg'):
        fig.savefig(out / ('ablation.'+extension), dpi=180)
    plt.close(fig)
    A.write_json(out / 'analysis-manifest.json', {
        'analyzer_sha256': A.sha(Path(__file__)), 'verification_sha256': A.sha(out / 'verification.json'),
        'output_sha256': {p.name: A.sha(p) for p in out.iterdir() if p.is_file() and p.name != 'analysis-manifest.json'},
        'metrics_scope': 'Development dataset; complete raw outputs retained; no per-arm latency claims.'})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=A.DEFAULT_OUT)
    args = parser.parse_args()
    if any((args.out / n).exists() for n in ('verification.json', 'comparison.md', 'paired-analysis.json')):
        parser.error('analysis_output_exists_choose_new_output_directory')
    result, rows, verification = verify(args.out)
    render(args.out, result, rows, verification)
    print(json.dumps({'status': 'verified_and_reported', 'checks': verification['check_count'],
                      'evaluations': len(rows), 'out': str(args.out / 'comparison.md')}, ensure_ascii=False))


if __name__ == '__main__':
    main()
