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
        if args[0]=='ps':return SimpleNamespace(stdout='\n'.join('id-'+name for name in args[3:])+'\n')
        if args[0]=='exec':return SimpleNamespace(stdout=json.dumps({'allowed':0,'denied':0,'denied_targets':[],'connect_failures':[]}))
        raise AssertionError(args)
    def command(args,**kwargs):
        assert args[:3]==['docker','inspect','--format']
        # Container environment, error prose, paths and names must never be archived.
        containers=[{'labels':{'com.docker.compose.project':'fixture',
                               'com.docker.compose.service':service,'secret':'PRIVATE_TOKEN'},
                     'state':{'Status':'exited' if service=='backend' else 'running',
                              'Running':service!='backend','OOMKilled':service=='backend',
                              'ExitCode':137 if service=='backend' else 0,'Error':'PRIVATE_PATH'},
                     'restart_count':2,'env':['PRIVATE_KEY']}
                    for service in (identity.removeprefix('id-') for identity in args[4:])]
        return SimpleNamespace(stdout='\n'.join(json.dumps(c) for c in containers))
    runtime=SimpleNamespace(dc=dc,project='fixture',env={})
    result=module.snapshot_runtime_diagnostics(runtime,command)
    assert result['capture_errors']==[]
    assert result['gateway_logs']['events']==[value]
    assert result['gateway_logs']['discarded_lines']==1
    backend=next(c for c in result['containers'] if c['service']=='backend')
    assert backend=={'service':'backend','status':'exited','running':False,'oom_killed':True,
                     'exit_code':137,'restart_count':2}
    assert {c['service'] for c in result['agent_services']}=={'agent','model-proxy'}
    assert result['model_proxy_status']=={'allowed':0,'denied':0,'connect_failures':[]}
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
    assert calls==['logs','ps','ps','exec']
    assert result['capture_errors']==['gateway_logs_OSError','container_state_OSError',
                                      'agent_container_state_OSError','model_proxy_status_OSError']
    assert 'PRIVATE_' not in json.dumps(result)


def test_runtime_snapshot_includes_agent_and_proxy_state_without_raw_proxy_data():
    from types import SimpleNamespace
    module=importlib.import_module('scripts.p1_3_gateway_diagnostics')
    calls=[]
    def dc(*args,**kwargs):
        calls.append(args)
        if args[0]=='logs':return SimpleNamespace(stdout='',stderr='')
        if args[0]=='ps':
            service_names=args[3:]
            return SimpleNamespace(stdout='\n'.join('id-'+name for name in service_names)+'\n')
        if args[0]=='exec':
            return SimpleNamespace(stdout=json.dumps({'allowed':2,'denied':1,
                'denied_targets':['PRIVATE_TARGET'],
                'connect_failures':[{'stage':'upstream_connect','exception_type':'ConnectionRefusedError','os_errno':111}]}))
        raise AssertionError(args)
    def command(args,**kwargs):
        ids=args[4:]
        names=[identity.removeprefix('id-') for identity in ids]
        return SimpleNamespace(stdout='\n'.join(json.dumps({
            'labels':{'com.docker.compose.project':'p','com.docker.compose.service':name},
            'state':{'Status':'running','Running':True,'OOMKilled':False,'ExitCode':0},
            'restart_count':0}) for name in names))
    result=module.snapshot_runtime_diagnostics(SimpleNamespace(dc=dc,project='p',env={}),command)
    assert result['capture_errors']==[]
    assert {c['service'] for c in result['agent_services']}=={'agent','model-proxy'}
    assert result['model_proxy_status']=={'allowed':2,'denied':1,
        'connect_failures':[{'stage':'upstream_connect','exception_type':'ConnectionRefusedError','os_errno':111}]}
    assert 'PRIVATE_' not in json.dumps(result)
    assert ('ps','--all','--quiet','agent','model-proxy') in calls


def test_proxy_status_capture_failure_is_explicit_and_other_state_survives():
    from types import SimpleNamespace
    module=importlib.import_module('scripts.p1_3_gateway_diagnostics')
    def dc(*args,**kwargs):
        if args[0]=='logs':return SimpleNamespace(stdout='',stderr='')
        if args[0]=='ps':return SimpleNamespace(stdout='\n'.join('id-'+name for name in args[3:]))
        if args[0]=='exec':raise TimeoutError('PRIVATE_PROXY_BODY')
        raise AssertionError(args)
    def command(args,**kwargs):
        services=[identity.removeprefix('id-') for identity in args[4:]]
        return SimpleNamespace(stdout='\n'.join(json.dumps({
            'labels':{'com.docker.compose.project':'p','com.docker.compose.service':service},
            'state':{'Status':'running','Running':True,'OOMKilled':False,'ExitCode':0},
            'restart_count':0}) for service in services))
    result=module.snapshot_runtime_diagnostics(SimpleNamespace(dc=dc,project='p',env={}),command)
    assert result['capture_errors']==['model_proxy_status_TimeoutError']
    assert len(result['agent_services'])==2 and len(result['containers'])==4
    assert result['model_proxy_status'] is None
    assert 'PRIVATE_' not in json.dumps(result)


@pytest.mark.parametrize('change',[
    {'allowed':True}, {'denied':-1}, {'connect_failures':[{}]},
    {'connect_failures':[{'stage':'upstream_connect','exception_type':'PRIVATE_TYPE','os_errno':1}]},
    {'connect_failures':[{'stage':'upstream_connect','exception_type':'OSError','os_errno':True}]},
    {'connect_failures':[{'stage':'upstream_connect','exception_type':'OSError','os_errno':1,'body':'PRIVATE_BODY'}]},
    {'connect_failures':[{}]*51},
])
def test_invalid_proxy_status_is_rejected(change):
    module=importlib.import_module('scripts.p1_3_gateway_diagnostics')
    status={'allowed':0,'denied':0,'denied_targets':[],'connect_failures':[]}
    with pytest.raises(ValueError,match='model_proxy_status_invalid'):
        module.project_model_proxy_status({**status,**change})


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
    result={'http_status':502,'generic_error':True,'retired_status':404,'client_tool_requests':1,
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


@pytest.mark.parametrize('diagnostic_error,cleanup_error',[(False,False),(True,False),(False,True)])
def test_fault_probe_seals_failed_observation_and_always_cleans_up(
        tmp_path,monkeypatch,diagnostic_error,cleanup_error):
    from types import SimpleNamespace
    module=importlib.import_module('scripts.check_p1_3_gateway_failures')
    binding={'run_profile':{},'source_revision':'rev','source_tree':'tree','tag':'tag','image_id':'image'}
    path=tmp_path/'binding.json';path.write_text(json.dumps(binding))
    output=tmp_path/'failed.json'
    events=[]
    diagnostics={'capture_errors':[],'gateway_logs':{'events':[]},'containers':[]}
    class Runtime:
        temp=tmp_path/'already-removed'
        def __init__(self,*a,**k):self.count=0
        def start(self):pass
        def reset_workspace(self,*a):pass
        def write_clients(self,*a):pass
        def observer_count(self):self.count+=1;return self.count-1
        def dc(self,*a,**k):return SimpleNamespace(stdout='{"allowed":0}')
        def snapshot_diagnostics(self):
            events.append('diagnostics')
            if diagnostic_error:raise OSError('PRIVATE_PROSE')
            return diagnostics
        def close(self):
            events.append('close')
            if cleanup_error:raise OSError('PRIVATE_PROSE')
    def command(args):
        if args[0]=='git':return 'tree' if args[-1]=='HEAD^{tree}' else 'rev'
        return json.dumps([{'Id':'image','Config':{'Labels':{'org.opencontainers.image.revision':'rev'}}}])
    monkeypatch.setattr(module,'Runtime',Runtime)
    monkeypatch.setattr(module,'command',command)
    monkeypatch.setattr(module,'READ_ERRORS_PROFILE',SimpleNamespace(verify_normative=lambda **k:{}))
    monkeypatch.setattr(module,'resolve_backend_target',lambda *a:{})
    monkeypatch.setattr(module,'verify_backend_image',lambda *a:None)
    monkeypatch.setattr(module,'verify_runtime_isolation',lambda *a:{'verified':True})
    monkeypatch.setattr(module,'probe',lambda *a:{'session_id':'s','http_status':200})
    assert module.main(['--binding',str(path),'--out',str(output)])==2
    record=json.loads(output.read_text())
    assert record['status']=='FAIL'
    expected={'capture_errors':['runtime_diagnostics_OSError']} if diagnostic_error else diagnostics
    assert record['runtime_diagnostics']==expected
    assert record['cleanup_ok'] is (not cleanup_error)
    assert record['cleanup_errors']==(['runtime_OSError'] if cleanup_error else [])
    assert 'PRIVATE_' not in output.read_text()
    assert record['failure_codes']==['fault_proof_ValueError']
    assert events==['diagnostics','close']


def test_backend_exit_before_tool_dispatch_keeps_exact_counts():
    from traceguard.mcp_http_types import RetryBudgetExceeded
    module=importlib.import_module('scripts.check_p1_3_gateway_failures')
    event=api().gateway_failure_evidence(RetryBudgetExceeded(status=502,attempts=2),
        stage='dispatch',method='tools/call',request_id='fault-read',session_id='session')
    result={'http_status':502,'generic_error':True,'retired_status':404,'client_tool_requests':1,
            'request_id_sha256':event['request_id_sha256'],'session_id_sha256':event['session_id_sha256']}
    diagnostics={'capture_errors':[],'gateway_logs':{'events':[event]},
                 'containers':[{'service':'backend','status':'exited','running':False}]}
    proof=module.verify_backend_exit_proof(result,diagnostics,backend_delta=0,proxy_tunnels=0)
    assert proof['observer_tool_dispatches']==0 and proof['client_tool_requests']==1
    assert proof['tool_retry_count']==0 and proof['transport_attempts_reported']==2
    for value in (0,2,True):
        with pytest.raises(ValueError,match='gateway_fault_proof'):
            module.verify_backend_exit_proof({**result,'client_tool_requests':value},diagnostics,
                                            backend_delta=0,proxy_tunnels=0)
