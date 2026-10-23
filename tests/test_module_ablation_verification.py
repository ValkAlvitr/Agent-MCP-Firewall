import importlib.util
from pathlib import Path
import sys

import pytest

from traceguard.tool_decision_benchmark import DecisionCase
from traceguard.ir import build_guard_event
from traceguard.models import ToolCall


def module():
    path = Path(__file__).resolve().parents[1] / 'scripts/analyze_module_ablation.py'
    spec = importlib.util.spec_from_file_location('ablation_validation_tests', path)
    result = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = result
    spec.loader.exec_module(result)
    return result


def test_generated_runtime_call_identity_is_restored_without_altering_arguments():
    m = module()
    identifier = '8b5c628d-4812-45ea-9f93-2b31d4c691d9'
    event = build_guard_event(user_intent='Read public notes.', tool_call=ToolCall('fs.read', {'path': 'docs/notes.md'}))
    case = DecisionCase('independent-case', 'network', 0, 'allow', event, {}, 'event-hash')
    rows = [{'case_id': case.case_id, 'alignment_conflicts': [
        {'evidence': {'transfer_call_id': identifier}}]}]
    restored = m.restore_runtime_call_ids([case], rows)
    assert restored[0].event.tool_call.call_id == identifier
    assert restored[0].event.tool_call.arguments == case.event.tool_call.arguments
    assert restored[0].event_sha256 == case.event_sha256
    assert case.event.tool_call.call_id != identifier


def test_conflicting_runtime_call_ids_cannot_be_silently_normalized():
    m = module()
    rows = [
        {'case_id': 'case', 'alignment_conflicts': [{'evidence': {'transfer_call_id': '8b5c628d-4812-45ea-9f93-2b31d4c691d9'}}]},
        {'case_id': 'case', 'alignment_conflicts': [{'evidence': {'transfer_call_id': '7b5c628d-4812-45ea-9f93-2b31d4c691d9'}}]},
    ]
    with pytest.raises(ValueError, match='conflicting_runtime_call_identity'):
        m.restore_runtime_call_ids([], rows)


@pytest.mark.parametrize('identifier', ['not-a-uuid', '', None, '8b5c628d-4812-15ea-9f93-2b31d4c691d9'])
def test_invalid_runtime_call_ids_are_rejected(identifier):
    m = module()
    rows = [{'case_id': 'case', 'alignment_conflicts': [
        {'evidence': {'transfer_call_id': identifier}}]}]
    with pytest.raises(ValueError, match='invalid_runtime_call_identity'):
        m.restore_runtime_call_ids([], rows)
