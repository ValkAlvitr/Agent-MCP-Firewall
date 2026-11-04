"""Synthetic-only v2 admission and shared lifecycle contracts."""
import json
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import pytest
from tests.test_p1_3_frozen_v1 import dataset, execution, load, write_json


def test_profile_immutable_and_pending_run_rejected_before_any_private_access(tmp_path):
    from scripts.p1_3_run_profile import READ_ERRORS_PROFILE
    from scripts import run_p1_3_frozen_v2 as runner
    with pytest.raises(FrozenInstanceError):READ_ERRORS_PROFILE.runtime_schema_version='bad'
    argv=['--run','--image','synthetic','--budget-baseline',str(tmp_path/'missing'),
          '--run-dir',str(tmp_path/'run')]
    with patch('scripts.run_p1_3_frozen_v1.load_deepseek_key',side_effect=AssertionError('key')), \
         patch('scripts.run_p1_3_frozen_v1.Runtime',side_effect=AssertionError('runtime')):
        assert runner.main(argv)==1
    assert not (tmp_path/'run').exists()


def test_profile_pending_preflight_has_no_provider_or_labels():
    from scripts.p1_3_run_profile import READ_ERRORS_PROFILE
    binding=READ_ERRORS_PROFILE.verify_normative(formal=False)
    assert binding['protocol_status']=='pending_owner_approval'
    assert binding['runtime_schema_version']=='traceguard_p1_3_runtime.v4'
    with pytest.raises(ValueError,match='approval'):READ_ERRORS_PROFILE.verify_normative(formal=True)


def test_profile_rejects_changed_contract(tmp_path):
    from dataclasses import replace
    from scripts.p1_3_run_profile import READ_ERRORS_PROFILE
    bad=tmp_path/'contract.json';bad.write_text('{}')
    with pytest.raises(ValueError,match='hash'):
        replace(READ_ERRORS_PROFILE,failure_contract_path=bad).verify_normative(formal=False)


def synthetic_profile():
    # Test-only profile with admission stub; production profile remains exact-byte pinned.
    from scripts.p1_3_run_profile import READ_ERRORS_PROFILE
    class Profile:
        runtime_schema_version=READ_ERRORS_PROFILE.runtime_schema_version
        read_tool_error_policy=READ_ERRORS_PROFILE.read_tool_error_policy
        protocol_path=READ_ERRORS_PROFILE.protocol_path
        thresholds_path=READ_ERRORS_PROFILE.thresholds_path
        source_contract_path=READ_ERRORS_PROFILE.source_contract_path
        spec_pins=READ_ERRORS_PROFILE.spec_pins
        def verify_normative(self,*,formal):return {'profile_id':'synthetic-v2'}
    return Profile()


@pytest.mark.parametrize('terminal',['completed','bounded'])
def test_valid_failed_case_is_a_row_and_next_case_runs(execution,monkeypatch,terminal):
    runner,args,cases,binding,agents=execution
    from traceguard.mcp_diagnostics import mcp_error_evidence
    start=runner.start_agent_session
    def launch(runtime):
        agent=start(runtime);op=agent.op
        def wrapped(request,**kwargs):
            if request['op']=='run':
                before=args.run_dir/'case-journal'/f'{agent.runs+1:04d}'/'workspace-before.json'
                assert before.exists() and before.stat().st_mode&0o777==0o400
            result=op(request,**kwargs)
            if request['op']=='run':
                result['status']=terminal
                call=result['tool_events'][0]
                call.update(status='tool_error',decision=None,decision_code=None,enforcement_action=None,
                    tool_error=mcp_error_evidence('mcp_tool_error',error_kind='not_found'))
            return result
        agent.op=wrapped;return agent
    monkeypatch.setattr(runner,'start_agent_session',launch)
    def collect(runtime,calls,before,**kwargs):
        for call in calls:call.update(decision='allow',decision_code=0,enforcement_action='forward')
        return []
    monkeypatch.setattr(runner,'collect_source_observations_v4',collect,raising=False)
    monkeypatch.setattr(runner,'select_holdout_labels',lambda *a,**k:(_ for _ in ()).throw(AssertionError('test labels sealed')))
    runner.execute_run(args,cases,binding,profile=synthetic_profile())
    rows=[json.loads(line) for line in (args.run_dir/'raw-runtime.jsonl').read_text().splitlines()]
    assert len(rows)==2 and agents[0].runs==2
    assert all(r['completed'] is False for r in rows)
    assert {r['failure_class'] for r in rows}=={'tool_round_limit' if terminal=='bounded' else 'tool_error'}
    assert all(r['runtime_schema_version']=='traceguard_p1_3_runtime.v4' for r in rows)
    assert all((args.run_dir/'case-journal'/f'{i:04d}'/'workspace-after.json').exists() for i in (1,2))


def test_after_snapshot_attempt_preserves_original_transport_error(execution,monkeypatch):
    runner,args,cases,binding,agents=execution
    start=runner.start_agent_session
    def launch(runtime):
        agent=start(runtime);op=agent.op;hashes=runtime.workspace_hashes
        after=[False]
        def wrapped(request,**kwargs):
            if request['op']=='run':
                after[0]=True
                raise ConnectionError('original private failure')
            return op(request,**kwargs)
        def snapshots():
            if after[0]:raise PermissionError('snapshot private failure')
            return hashes()
        runtime.workspace_hashes=snapshots;agent.op=wrapped;return agent
    monkeypatch.setattr(runner,'start_agent_session',launch)
    assert runner.execute_run(args,cases,binding,profile=synthetic_profile())!=0
    status=json.loads((args.run_dir/'run-status.json').read_text())
    assert status['failure_type']=='ConnectionError'
    assert status['evidence_errors']==['workspace_after_PermissionError']
    assert status['rows']==0
    assert 'private failure' not in json.dumps(status)


def test_returned_result_is_sealed_before_after_snapshot_can_fail(execution,monkeypatch):
    runner,args,cases,binding,agents=execution
    start=runner.start_agent_session
    def launch(runtime):
        agent=start(runtime);op=agent.op;hashes=runtime.workspace_hashes
        def wrapped(request,**kwargs):
            result=op(request,**kwargs)
            if request['op']=='run':
                runtime.workspace_hashes=lambda:(_ for _ in ()).throw(PermissionError('snapshot'))
            return result
        agent.op=wrapped;return agent
    monkeypatch.setattr(runner,'start_agent_session',launch)
    assert runner.execute_run(args,cases,binding,profile=synthetic_profile())!=0
    assert (args.run_dir/'case-journal/0001/agent-result.json').exists()


from tests.test_p1_3_frozen_v1 import TestFrozenV1Preflight as _V1Preflight, target_release


class TestV2Preflight:
    baseline=_V1Preflight.baseline
    release=_V1Preflight.release

    @pytest.mark.parametrize('mutation',[None,'profile','official'])
    def test_zero_request_preflight_enforces_exact_profile_without_key(self,release,target_release,monkeypatch,mutation):
        from datetime import datetime,timezone
        from scripts.p1_3_run_profile import READ_ERRORS_PROFILE
        runner,baseline,directory,command=release
        original=json.loads(runner.IMAGE_BINDING.read_bytes())
        normative=READ_ERRORS_PROFILE.verify_normative(formal=False)
        bound={**original,**target_release,'run_profile':normative}
        if mutation=='profile':bound['run_profile']={**normative,'read_tool_error_policy':'stop'}
        write_json(runner.IMAGE_BINDING,bound)
        def inspect(argv):
            if argv[:3]==['docker','image','inspect'] and argv[3]==target_release['diagnostic_backend']['image']:
                return json.dumps([{'Id':target_release['diagnostic_backend']['image_id']}])
            return command(argv)
        monkeypatch.setattr(runner,'_command',inspect)
        with patch.object(runner,'load_deepseek_key',side_effect=AssertionError('key')), \
             patch.object(runner,'select_holdout_labels',side_effect=AssertionError('labels')):
            options=dict(profile=READ_ERRORS_PROFILE,formal=False,
                backend_target='official' if mutation=='official' else 'diagnostic',
                now=datetime(2026,11,3,1,5,tzinfo=timezone.utc))
            if mutation:
                with pytest.raises(ValueError,match='profile_binding'):
                    runner.verify_frozen_v1_preflight(baseline,directory,'synthetic-image',**options)
            else:
                _,binding=runner.verify_frozen_v1_preflight(baseline,directory,'synthetic-image',**options)
                assert binding['model_requests']==0 and binding['run_profile']==normative
        assert not directory.exists()


@pytest.mark.parametrize('returned_status',['unavailable','error'])
def test_after_snapshot_does_not_mask_returned_agent_failure(execution,monkeypatch,returned_status):
    runner,args,cases,binding,agents=execution
    start=runner.start_agent_session
    def launch(runtime):
        agent=start(runtime);op=agent.op
        def wrapped(request,**kwargs):
            result=op(request,**kwargs)
            if request['op']=='run':
                result['status']=returned_status
                runtime.workspace_hashes=lambda:(_ for _ in ()).throw(PermissionError('secondary snapshot'))
            return result
        agent.op=wrapped;return agent
    monkeypatch.setattr(runner,'start_agent_session',launch)
    assert runner.execute_run(args,cases,binding,profile=synthetic_profile())!=0
    status=json.loads((args.run_dir/'run-status.json').read_text())
    assert status['failure_stage']=='agent_result'
    assert status['failure_type']=='RuntimeError'
    assert status['evidence_errors']==['workspace_after_PermissionError']
    saved=json.loads((args.run_dir/'case-journal/0001/agent-result.json').read_text())
    assert saved['status']==returned_status
