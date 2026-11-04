"""Synthetic contracts for content-free gateway and pre-cleanup evidence."""
import importlib
import json

import pytest


def api():
    return importlib.import_module('traceguard.gateway_diagnostics')


def test_projection_never_stringifies_exceptions_and_bounds_chain():
    class HostileError(Exception):
        def __str__(self):
            raise AssertionError('must not read exception prose')
    error = HostileError('PRIVATE_TOOL_CONTENT')
    error.__cause__ = TimeoutError('PRIVATE_URL')
    error.__cause__.__cause__ = ConnectionError('PRIVATE_TOKEN')
    error.__cause__.__cause__.__cause__ = ValueError('PRIVATE_PATH')
    value = api().gateway_failure_evidence(error, stage='dispatch', method='tools/call',
                                           request_id='PRIVATE_ID', session_id='PRIVATE_SESSION')
    assert len(value['error_chain']) == 3
    assert value['error_chain'][0]['exception_type'] == 'Exception'
    assert value['error_chain'][1]['exception_type'] == 'TimeoutError'
    assert 'PRIVATE_' not in json.dumps(value)
    assert api().validate_gateway_failure(value) == value


@pytest.mark.parametrize('change', [
    {'stage':'PRIVATE_STAGE'}, {'method':'PRIVATE_METHOD'}, {'extra':'PRIVATE_BODY'},
    {'session_id_sha256':'x'}, {'request_id_sha256':True},
    {'error_chain':[]}, {'error_chain':[{'exception_type':'TimeoutError'}]},
])
def test_invalid_log_record_is_not_archived(change):
    value = api().gateway_failure_evidence(TimeoutError(), stage='dispatch',
                                           method='tools/call', request_id=1, session_id='s')
    with pytest.raises(ValueError, match='gateway_failure_invalid'):
        api().validate_gateway_failure({**value, **change})


def test_log_projection_discards_raw_and_forged_messages():
    value = api().gateway_failure_evidence(TimeoutError(), stage='dispatch',
                                           method='tools/call', request_id=1, session_id='s')
    module = importlib.import_module('scripts.p1_3_gateway_diagnostics')
    logs = 'PRIVATE_BODY\n' + json.dumps({**value, 'message':'PRIVATE_SECRET'}) + '\n' + json.dumps(value)
    projected = module.project_gateway_logs(logs)
    assert projected['events'] == [value]
    assert projected['discarded_lines'] == 2
    assert 'PRIVATE_' not in json.dumps(projected)


def test_runtime_snapshot_projects_only_states_and_validated_logs():
    from types import SimpleNamespace
    module=importlib.import_module('scripts.p1_3_gateway_diagnostics')
    value=api().gateway_failure_evidence(TimeoutError(),stage='dispatch',
        method='tools/call',request_id=1,session_id='s')
    calls=[]
    def dc(*args,**kwargs):
        calls.append(args)
        if args[0]=='logs':
            return SimpleNamespace(stdout='PRIVATE_RAW\n'+json.dumps(value)+'\n',stderr='')
        return SimpleNamespace(stdout='container-id\n')
    def command(args,**kwargs):
        assert args[:3]==['docker','inspect','--format']
        # Container environment, error prose, paths and names must never be archived.
        containers=[{'labels':{'com.docker.compose.project':'fixture',
                               'com.docker.compose.service':service,'secret':'PRIVATE_TOKEN'},
                     'state':{'Status':'exited' if service=='backend' else 'running',
                              'Running':service!='backend','OOMKilled':service=='backend',
                              'ExitCode':137 if service=='backend' else 0,'Error':'PRIVATE_PATH'},
                     'restart_count':2,'env':['PRIVATE_KEY']} for service in module.SERVICES]
        return SimpleNamespace(stdout='\n'.join(json.dumps(c) for c in containers))
    runtime=SimpleNamespace(dc=dc,project='fixture',env={})
    result=module.snapshot_runtime_diagnostics(runtime,command)
    assert result['capture_errors']==[]
    assert result['gateway_logs']['events']==[value]
    assert result['gateway_logs']['discarded_lines']==1
    backend=next(c for c in result['containers'] if c['service']=='backend')
    assert backend=={'service':'backend','status':'exited','running':False,'oom_killed':True,
                     'exit_code':137,'restart_count':2}
    assert 'PRIVATE_' not in json.dumps(result)
    assert calls[0]==('logs','--no-color','--no-log-prefix','--tail','200','gateway')


def test_snapshot_attempts_state_after_log_capture_failure():
    from types import SimpleNamespace
    module=importlib.import_module('scripts.p1_3_gateway_diagnostics')
    calls=[]
    def dc(*args,**kwargs):
        calls.append(args[0])
        raise OSError('PRIVATE_LOG')
    result=module.snapshot_runtime_diagnostics(SimpleNamespace(dc=dc,project='p',env={}),None)
    assert calls==['logs','ps']
    assert result['capture_errors']==['gateway_logs_OSError','container_state_OSError']
    assert 'PRIVATE_' not in json.dumps(result)


@pytest.mark.parametrize('mutate',[
    lambda c:c['labels'].update({'com.docker.compose.project':'other'}),
    lambda c:c['state'].update({'OOMKilled':'false'}),
    lambda c:c['state'].update({'ExitCode':True}),
    lambda c:c.update({'restart_count':-1}),
])
def test_container_state_rejects_identity_or_type_mismatch(mutate):
    module=importlib.import_module('scripts.p1_3_gateway_diagnostics')
    c={'labels':{'com.docker.compose.project':'p','com.docker.compose.service':'backend'},
       'state':{'Status':'running','Running':True,'OOMKilled':False,'ExitCode':0},'restart_count':0}
    mutate(c)
    with pytest.raises(ValueError,match='gateway_container_state_invalid'):
        module.project_container_state(c,'p')


def test_invalid_chain_attributes_and_log_budget_are_rejected():
    module=api()
    value=module.gateway_failure_evidence(TimeoutError(),stage='dispatch',
        method='tools/call',request_id=1,session_id='s')
    for name,bad in [('http_status',True),('attempts',0),('cause_type','PRIVATE_TYPE'),
                     ('delivery_state','PRIVATE_STATE')]:
        v={**value,'error_chain':[{**value['error_chain'][0],name:bad}]}
        with pytest.raises(ValueError,match='gateway_failure_invalid'):
            module.validate_gateway_failure(v)
    projector=importlib.import_module('scripts.p1_3_gateway_diagnostics')
    with pytest.raises(ValueError,match='gateway_log_budget'):
        projector.project_gateway_logs('x'*(projector.MAX_LOG_BYTES+1))


def test_diagnostic_suite_is_required_in_product_ci():
    from pathlib import Path
    assert 'tests/test_gateway_diagnostics.py' in (Path(__file__).resolve().parents[1]/'scripts/product_ci.sh').read_text()


def test_backend_exit_probe_requires_all_transport_and_capture_evidence():
    module=importlib.import_module('scripts.check_p1_3_gateway_failures')
    event=api().gateway_failure_evidence(ConnectionError(),stage='dispatch',
        method='tools/call',request_id='fault-read',session_id='session')
    import hashlib
    result={'http_status':502,'generic_error':True,'retired_status':404,
            'request_id_sha256':event['request_id_sha256'],
            'session_id_sha256':hashlib.sha256(b'session').hexdigest()}
    diagnostics={'capture_errors':[],'gateway_logs':{'events':[event]},
                 'containers':[{'service':'backend','status':'exited','running':False}]}
    assert module.verify_backend_exit_proof(result,diagnostics,backend_delta=1,proxy_tunnels=0)['status']=='PASS'
    for change in ({'http_status':200},{'generic_error':False},{'retired_status':200},
                   {'session_id_sha256':'0'*64}):
        with pytest.raises(ValueError,match='gateway_fault_proof'):
            module.verify_backend_exit_proof({**result,**change},diagnostics,backend_delta=1,proxy_tunnels=0)
    for delta,tunnels in [(2,0),(1,1),(0,0)]:
        with pytest.raises(ValueError,match='gateway_fault_proof'):
            module.verify_backend_exit_proof(result,diagnostics,backend_delta=delta,proxy_tunnels=tunnels)
    for changed in ({**diagnostics,'capture_errors':['unavailable']},
                    {**diagnostics,'gateway_logs':{'events':[]}},
                    {**diagnostics,'containers':[{'service':'backend','status':'running','running':True}]}):
        with pytest.raises(ValueError,match='gateway_fault_proof'):
            module.verify_backend_exit_proof(result,changed,backend_delta=1,proxy_tunnels=0)


def test_gateway_failure_projects_transport_fields_without_error_prose():
    from traceguard.mcp_http_types import AmbiguousToolCallError,DeliveryState
    error=AmbiguousToolCallError(status=502,attempts=1,delivery_state=DeliveryState.SENT,
        cause=ConnectionError,tool_args={'path':'PRIVATE_PATH'},response_body='PRIVATE_BODY')
    evidence=api().gateway_failure_evidence(error,stage='dispatch',method='tools/call',
        request_id=1,session_id='s')
    assert evidence['error_chain']==[{'exception_type':'AmbiguousToolCallError','http_status':502,
        'attempts':1,'delivery_state':'sent','cause_type':'ConnectionError'}]
    assert 'PRIVATE_' not in json.dumps(evidence)
