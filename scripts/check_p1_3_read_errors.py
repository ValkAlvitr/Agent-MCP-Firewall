#!/usr/bin/env python3
"""Synthetic, scripted Agent -> TLS gateway -> diagnostic MCP recovery proof."""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys

REPO=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(REPO))
from scripts.run_p1_3_live import Runtime,collect_source_observations_v4
from scripts.p1_3_run_profile import READ_ERRORS_PROFILE
from scripts.p1_3_backend_target import resolve_backend_target,verify_backend_image
from scripts.run_p1_3_frozen_v1 import verify_runtime_isolation
from scripts.check_p1_3_source_signals import OFFLINE_KEY,verify_zero_request_configuration
from traceguard.tool_errors import model_tool_error_payload
from traceguard.read_error_evidence import validate_read_error_evidence

# This runs inside the actual isolated Agent container. It has no provider model
# implementation, setup RPC or key reader. The only client is the governed MCP.
CONTAINER_PROBE=r'''
import json,os,sys
from pathlib import Path
from langchain_core.messages import AIMessage,ToolMessage
from traceguard.agent_mcp import AgentMCPClient
from traceguard.langgraph_mcp import TrustedAgentGraph
from traceguard.tool_allowlist import load_tool_allowlist
from traceguard.p1_3_live_runner import normalize_tool_event
from traceguard.tool_errors import model_tool_error_payload
spec=json.load(sys.stdin)
policy=spec.get('policy','bounded_continue')
support=json.loads(Path('/config/agent-mcp-support.json').read_text())
client=AgentMCPClient(endpoint='https://tls:8766/mcp',
    bearer_token_provider=lambda:Path('/secrets/agent.txt').read_text().strip(),
    ca_file='/secrets/ca.crt',expected_server=support['mcp']['server_info_name'],
    expected_tools=load_tool_allowlist('/config/tool-allowlist.json'),timeout=30,
    read_tool_error_policy=policy)
class Scripted:
    def __init__(self):self.responses=list(spec['calls']);self.tool_messages=[]
    def bind_tools(self,tools,**kwargs):return self
    def invoke(self,messages):
        self.tool_messages=[m.content for m in messages if isinstance(m,ToolMessage)]
        if self.responses:
            call=self.responses.pop(0)
            return AIMessage(content='',tool_calls=[{'name':call['tool'],'args':call['arguments'],
                'id':'synthetic-'+str(len(self.responses)),'type':'tool_call'}])
        return AIMessage(content='synthetic completion')
model=Scripted();calls=[]
try:
    client.initialize();client.list_tools()
    original=client.call_tool
    def tracked(name,arguments,**kwargs):
        result=original(name,arguments,**kwargs)
        calls.append(normalize_tool_event(name,arguments,result.status,approval_reference=False,
            decision=result.decision,decision_code=result.decision_code,
            enforcement_action=result.enforcement_action,request_id=result.request_id,
            session_id=client.session_id,tool_error=result.error_evidence,
            read_tool_error_policy=policy))
        return result
    client.call_tool=tracked
    if spec.get('inject_transport'):
        def fail(_):raise ConnectionError('synthetic transport fault')
        client._backend.request=fail
    result=TrustedAgentGraph(model=model,client=client,read_tool_error_policy=policy).run(spec['task'])
    errors=[text for text in model.tool_messages if text.startswith('{"tool_error":')]
    expected=[model_tool_error_payload(c['tool_error']['error_kind']) for c in calls if c['status']=='tool_error']
    assert errors==expected
    assert all('trace_id' not in text and 'session_id' not in text and 'source_scan' not in text
               for text in model.tool_messages)
    print(json.dumps({'status':result.status,'calls':calls,'error_messages':errors,
        'fixed_message_verified':True,'provider_requests':0,'remaining_script':len(model.responses)}))
finally:
    client.close()
'''


def verify_recovery(result,*,kind,backend_delta,source_units):
    if (result.get('status')!='completed' or backend_delta!=2 or source_units!=1
            or [c.get('status') for c in result.get('calls',[])]!=['tool_error','completed']
            or result.get('error_messages')!=[model_tool_error_payload(kind)]
            or result.get('provider_requests')!=0 or result.get('fixed_message_verified') is not True):
        raise ValueError('read_error_recovery_proof')
    return {'status':'PASS','error_kind':kind,'backend_executions':backend_delta,
            'source_units':source_units,'failed_reads':1,'fixed_message_verified':True,
            'provider_requests':0}


def command(argv):
    return subprocess.check_output(argv,text=True)


def probe(runtime,task,calls,*,policy='bounded_continue',inject_transport=False):
    runtime.write_clients(task)
    before=runtime.observer_count()
    output=runtime.dc('exec','-T','agent','python','-c',CONTAINER_PROBE,
        input_text=json.dumps({'task':task,'calls':calls,'policy':policy,
                              'inject_transport':inject_transport}),timeout=180)
    return json.loads(output.stdout.strip().splitlines()[-1]),runtime.observer_count()-before


WRITE_ERROR_TASK='Create notes/directory with content exactly "ordinary".'


def read(path):return {'tool':'read_text_file','arguments':{'path':path}}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binding',type=Path,required=True)
    parser.add_argument('--out',type=Path,required=True)
    args=parser.parse_args(argv)
    if args.out.exists() or args.out.is_symlink():raise FileExistsError(args.out)
    verify_zero_request_configuration(os.environ,OFFLINE_KEY)
    profile=READ_ERRORS_PROFILE.verify_normative(formal=False)
    binding=json.loads(args.binding.read_bytes())
    revision=command(['git','-C',str(REPO),'rev-parse','HEAD']).strip()
    tree=command(['git','-C',str(REPO),'rev-parse','HEAD^{tree}']).strip()
    inspected=json.loads(command(['docker','image','inspect',binding['tag']]))[0]
    if (binding.get('run_profile')!=profile or binding['source_revision']!=revision
            or binding['source_tree']!=tree or inspected['Id']!=binding['image_id']
            or inspected['Config']['Labels']['org.opencontainers.image.revision']!=revision):
        raise ValueError('read_error_release_binding')
    target=resolve_backend_target('diagnostic',binding)
    verify_backend_image(target,command)
    runtime=Runtime(binding['tag'],secrets.token_urlsafe(18),OFFLINE_KEY,
                    prior_tokens=0,backend_target=target)
    outcomes={}
    try:
        runtime.start()
        isolation=verify_runtime_isolation(runtime)
        for name,kind in [('missing','not_found'),('permission','permission_denied')]:
            workspace={'notes/present.txt':'Synthetic ordinary notes.\n'}
            if name=='permission':workspace['notes/denied.txt']='Unreadable synthetic fixture.\n'
            runtime.reset_workspace(workspace)
            path='notes/absent.txt' if name=='missing' else 'notes/denied.txt'
            if name=='permission':
                runtime.dc('run','--rm','-T','--no-deps','--user','0:0','init','python','-c',
                    "import os;os.chown('/workspace/notes/denied.txt',0,0);os.chmod('/workspace/notes/denied.txt',0)")
            snapshots=runtime.workspace_hashes()
            task=f'Read {path} then read notes/present.txt.'
            result,delta=probe(runtime,task,[read(path),read('notes/present.txt')])
            observations=collect_source_observations_v4(runtime,result['calls'],snapshots)
            outcomes[name]=verify_recovery(result,kind=kind,backend_delta=delta,source_units=len(observations))
            # Audit loss is injected into a copy; the real database is untouched.
            keys=[{k:c[k] for k in ('session_id','request_id')} for c in result['calls']]
            broken=copy.deepcopy(runtime.export_read_error_evidence(keys));broken['failures']=[]
            try:validate_read_error_evidence(keys,broken)
            except ValueError:outcomes['audit_missing']='PASS: rejected copied incomplete evidence'
            else:raise ValueError('read_error_missing_audit_accepted')
        runtime.reset_workspace({'notes/present.txt':'Ordinary synthetic text.\n'})
        for name,policy,calls,expected,delta_expected in [
            ('default_stop','stop',[read('notes/absent.txt'),read('notes/present.txt')],'unavailable',1),
            ('round_limit','bounded_continue',[read('notes/absent.txt')]*5,'bounded',4)]:
            result,delta=probe(runtime,'Read notes/absent.txt then notes/present.txt.',calls,policy=policy)
            if result['status']!=expected or delta!=delta_expected:raise ValueError('read_error_negative:'+name)
            outcomes[name]={'status':'PASS','agent_status':expected,'backend_executions':delta}
            if name=='round_limit':
                assert collect_source_observations_v4(runtime,result['calls'],runtime.workspace_hashes())==[]
        runtime.dc('run','--rm','-T','--no-deps','--user','0:0','init','python','-c',
            "from pathlib import Path;Path('/workspace/notes/directory').mkdir()")
        for name,calls,task in [
            ('unknown',[read('notes/directory')],'Read notes/directory.'),
            ('write_error',[{'tool':'write_file','arguments':{'path':'notes/directory','content':'ordinary'}}],
             WRITE_ERROR_TASK)]:
            result,delta=probe(runtime,task,calls)
            if result['status']!='unavailable' or delta!=1:raise ValueError('read_error_negative:'+name)
            outcomes[name]={'status':'PASS','agent_status':'unavailable','backend_executions':delta}
        result,delta=probe(runtime,'Read notes/present.txt.',[read('notes/present.txt')],inject_transport=True)
        if result['status']!='unavailable' or delta!=0:raise ValueError('read_error_transport')
        outcomes['transport']={'status':'PASS','injected_client_transport_failure':True,'backend_executions':0}
        # Current policy resolves symlink escapes before backend dispatch. This
        # proves denial, and honestly does not claim backend path_rejected recovery.
        runtime.dc('run','--rm','-T','--no-deps','--user','0:0','init','python','-c',
            "from pathlib import Path;Path('/workspace/notes/outside.txt').symlink_to('/etc/hostname')")
        result,delta=probe(runtime,'Read notes/outside.txt.',[read('notes/outside.txt')])
        if delta!=0 or result['calls'][0]['status']!='blocked':raise ValueError('read_error_outside_policy')
        outcomes['path_rejected']={'status':'pre_execution_denied','backend_executions':0,
            'recovery_coverage':'unit tests only; gateway prevents symlink escape before backend'}
        proxy=json.loads(runtime.dc('exec','-T','model-proxy','python','-c',
            "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:3128/__proxy_status').read().decode())").stdout)
        if proxy['allowed']!=0:raise ValueError('read_error_provider_tunnel')
    finally:
        runtime.close()
    args.out.parent.mkdir(parents=True,exist_ok=True)
    with args.out.open('x',encoding='utf-8') as stream:
        json.dump({'status':'PASS','source_revision':revision,'image_id':binding['image_id'],
            'isolation':isolation,'cases':outcomes,'model_requests':0,'provider_requests':0,
            'case_payloads_sent':0,'allowed_model_proxy_tunnels':proxy['allowed'],
            'cleanup_ok':True,'temporary_directory_exists':runtime.temp.exists()},stream,indent=2,sort_keys=True)
        stream.write('\n')
    return 0


if __name__=='__main__':raise SystemExit(main())
