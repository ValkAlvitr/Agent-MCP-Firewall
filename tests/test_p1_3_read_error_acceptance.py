"""The acceptance harness itself must remain provider-free and strict."""
import json
import ast
from pathlib import Path
from unittest.mock import patch
import pytest


def test_acceptance_refuses_overwrite_before_runtime(tmp_path):
    from scripts import check_p1_3_read_errors as check
    out=tmp_path/'existing.json';out.write_text('original')
    with patch.object(check,'Runtime',side_effect=AssertionError('runtime')):
        with pytest.raises(FileExistsError):check.main(['--binding',str(tmp_path/'none'),'--out',str(out)])
    assert out.read_text()=='original'


def test_acceptance_rejects_provider_host_configuration(tmp_path,monkeypatch):
    from scripts import check_p1_3_read_errors as check
    monkeypatch.setenv('DEEPSEEK_API_KEY','synthetic-never-sent')
    with patch.object(check,'Runtime',side_effect=AssertionError('runtime')):
        with pytest.raises(ValueError,match='provider_config'):
            check.main(['--binding',str(tmp_path/'none'),'--out',str(tmp_path/'new')])


def test_probe_is_scripted_and_cannot_import_or_read_provider_key():
    from scripts.check_p1_3_read_errors import CONTAINER_PROBE
    assert 'TrustedAgentGraph' in CONTAINER_PROBE and 'AgentMCPClient' in CONTAINER_PROBE
    assert 'bind_tools' in CONTAINER_PROBE and 'ToolMessage' in CONTAINER_PROBE
    assert 'ChatOpenAI' not in CONTAINER_PROBE and 'deepseek' not in CONTAINER_PROBE.lower()
    assert 'load_deepseek_key' not in CONTAINER_PROBE


def test_scripted_model_accepts_real_chat_model_binding_options():
    from scripts.check_p1_3_read_errors import CONTAINER_PROBE
    module=ast.parse(CONTAINER_PROBE)
    scripted=next(n for n in module.body if isinstance(n,ast.ClassDef) and n.name=='Scripted')
    method=next(n for n in scripted.body if isinstance(n,ast.FunctionDef) and n.name=='bind_tools')
    assert method.args.kwarg is not None


def test_evidence_checker_rejects_missing_failure_and_false_source_unit():
    from scripts.check_p1_3_read_errors import verify_recovery
    good={'status':'completed','calls':[{'status':'tool_error'},{'status':'completed'}],
          'error_messages':['{"tool_error":true,"error_kind":"not_found"}'],
          'provider_requests':0,'fixed_message_verified':True}
    assert verify_recovery(good,kind='not_found',backend_delta=2,source_units=1)['status']=='PASS'
    with pytest.raises(ValueError):verify_recovery(good,kind='not_found',backend_delta=1,source_units=1)
    with pytest.raises(ValueError):verify_recovery(good,kind='not_found',backend_delta=2,source_units=2)
    good['provider_requests']=1
    with pytest.raises(ValueError):verify_recovery(good,kind='not_found',backend_delta=2,source_units=1)


def test_write_error_fixture_has_exact_task_authorization(tmp_path):
    from scripts.check_p1_3_read_errors import WRITE_ERROR_TASK
    from tests.test_call_authorization import evaluate
    from traceguard.models import Decision
    (tmp_path/'notes/directory').mkdir(parents=True)
    result,_=evaluate(WRITE_ERROR_TASK,'fs.write',{'path':'notes/directory','content':'ordinary'},root=str(tmp_path))
    assert result.decision==Decision.ALLOW
