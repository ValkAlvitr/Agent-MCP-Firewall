#!/usr/bin/env python3
"""Zero-provider fault injection: retire a governed session after backend exit."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import secrets
import sys

REPO=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(REPO))
from scripts.run_p1_3_live import Runtime,close_run_resources
from scripts.p1_3_run_profile import READ_ERRORS_PROFILE
from scripts.p1_3_backend_target import resolve_backend_target,verify_backend_image
from scripts.run_p1_3_frozen_v1 import verify_runtime_isolation
from scripts.check_p1_3_source_signals import OFFLINE_KEY,verify_zero_request_configuration
from scripts.check_p1_3_read_errors import command

# Raw MCP requests in the isolated Agent container allow the host to stop the
# backend between session initialization and a single tool request. No model,
# key reader, retry or evaluation data is involved.
CONTAINER_PROBE=r'''
import hashlib,json,ssl,sys,urllib.request,urllib.error
from pathlib import Path
from traceguard.agent_mcp import PROTOCOL_VERSION
spec=json.load(sys.stdin)
context=ssl.create_default_context(cafile='/secrets/ca.crt')
headers={'Authorization':'Bearer '+Path('/secrets/agent.txt').read_text().strip(),
         'Content-Type':'application/json','Accept':'application/json, text/event-stream',
         'MCP-Protocol-Version':PROTOCOL_VERSION}
if spec.get('session_id'):headers['Mcp-Session-Id']=spec['session_id']
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context))
tool_requests=0
def rpc(payload):
    global tool_requests
    if payload.get('method')=='tools/call':tool_requests+=1
    request=urllib.request.Request('https://tls:8766/mcp',data=json.dumps(payload).encode(),headers=headers)
    try:
        with opener.open(request,timeout=30) as response:
            data=response.read();body=json.loads(data) if data else {}
            return response.status,response.headers.get('Mcp-Session-Id'),body
    except urllib.error.HTTPError as error:
        return error.code,None,json.loads(error.read())
if spec['op']=='initialize':
    status,sid,body=rpc({'jsonrpc':'2.0','id':'fault-init','method':'initialize',
        'params':{'protocolVersion':PROTOCOL_VERSION,'capabilities':{},
                  'clientInfo':{'name':'synthetic-fault-client','version':'1'}}})
    support=json.loads(Path('/config/agent-mcp-support.json').read_text())
    assert status==200 and sid and body['result']['serverInfo']['name']==support['mcp']['server_info_name']
    headers['Mcp-Session-Id']=sid
    assert rpc({'jsonrpc':'2.0','method':'notifications/initialized'})[0]==202
    status,_,body=rpc({'jsonrpc':'2.0','id':'fault-list','method':'tools/list','params':{}})
    assert status==200 and any(t['name']=='read_text_file' for t in body['result']['tools'])
    print(json.dumps({'session_id':sid}))
else:
    request_id='fault-read'
    status,_,body=rpc({'jsonrpc':'2.0','id':request_id,'method':'tools/call',
        'params':{'name':'read_text_file','arguments':{'path':'notes/present.txt'}}})
    retired,_,_=rpc({'jsonrpc':'2.0','id':'fault-retired','method':'ping'})
    print(json.dumps({'http_status':status,'retired_status':retired,'client_tool_requests':tool_requests,
        'generic_error':body=={'jsonrpc':'2.0','id':request_id,
            'error':{'code':-32000,'message':'TraceGuard gateway error'}},
        'request_id_sha256':hashlib.sha256(json.dumps(request_id,separators=(',',':')).encode()).hexdigest(),
        'session_id_sha256':hashlib.sha256(spec['session_id'].encode()).hexdigest()}))
'''


def verify_backend_exit_proof(result,diagnostics,*,backend_delta,proxy_tunnels):
    events=(diagnostics.get('gateway_logs') or {}).get('events',[])
    matching=[event for event in events if event.get('stage')=='dispatch'
        and event.get('method')=='tools/call'
        and event.get('request_id_sha256')==result.get('request_id_sha256')
        and event.get('session_id_sha256')==result.get('session_id_sha256')]
    backend=[c for c in diagnostics.get('containers',[]) if c.get('service')=='backend']
    if (result.get('http_status')!=502 or result.get('generic_error') is not True
            or result.get('retired_status')!=404
            or type(result.get('client_tool_requests')) is not int or result['client_tool_requests']!=1
            or type(backend_delta) is not int or backend_delta not in (0,1)
            or type(proxy_tunnels) is not int or proxy_tunnels!=0
            or diagnostics.get('capture_errors')!=[] or len(matching)!=1
            or len(backend)!=1 or backend[0].get('status')!='exited'
            or backend[0].get('running') is not False):
        raise ValueError('gateway_fault_proof')
    error=matching[0]['error_chain'][0]
    if backend_delta==0 and error['exception_type'] not in {
            'RetryBudgetExceeded','SessionExpiredError','BackendClosedError'}:
        raise ValueError('gateway_fault_proof')
    return {'status':'PASS','fault':'backend_exit','http_status':502,
            'retired_status':404,'observer_tool_dispatches':backend_delta,
            'client_tool_requests':result['client_tool_requests'],'tool_retry_count':0,
            'transport_exception_type':error['exception_type'],
            'transport_attempts_reported':error.get('attempts'),
            'matched_gateway_failures':1,'provider_requests':0}


def probe(runtime,spec):
    output=runtime.dc('exec','-T','agent','python','-c',CONTAINER_PROBE,
                      input_text=json.dumps(spec),timeout=90)
    return json.loads(output.stdout.strip().splitlines()[-1])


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
        raise ValueError('gateway_fault_release_binding')
    target=resolve_backend_target('diagnostic',binding)
    verify_backend_image(target,command)
    runtime=Runtime(binding['tag'],secrets.token_urlsafe(18),OFFLINE_KEY,
                    prior_tokens=0,backend_target=target)
    result={};delta=None;proxy={};isolation=None;failure_codes=[]
    try:
        runtime.start()
        isolation=verify_runtime_isolation(runtime)
        runtime.reset_workspace({'notes/present.txt':'Ordinary synthetic text.\n'})
        runtime.write_clients('Read notes/present.txt.')
        session=probe(runtime,{'op':'initialize'})
        before=runtime.observer_count()
        runtime.dc('stop','--timeout','1','backend',timeout=30)
        result=probe(runtime,{'op':'read',**session})
        delta=runtime.observer_count()-before
        proxy=json.loads(runtime.dc('exec','-T','model-proxy','python','-c',
            "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:3128/__proxy_status').read().decode())").stdout)
    except Exception as exc:
        failure_codes.append('fault_execution_'+type(exc).__name__)
    finally:
        try:
            diagnostics=runtime.snapshot_diagnostics()
        except Exception as exc:
            diagnostics={'capture_errors':['runtime_diagnostics_'+type(exc).__name__]}
        finally:
            cleanup_errors=close_run_resources(None,runtime)
    proof=None
    try:
        proof=verify_backend_exit_proof(result,diagnostics,backend_delta=delta,proxy_tunnels=proxy.get('allowed'))
    except Exception as exc:
        failure_codes.append('fault_proof_'+type(exc).__name__)
    passed=not failure_codes and not cleanup_errors
    args.out.parent.mkdir(parents=True,exist_ok=True)
    with args.out.open('x',encoding='utf-8') as stream:
        json.dump({'status':'PASS' if passed else 'FAIL','failure_codes':failure_codes,
            'cleanup_errors':cleanup_errors,'client_observation':result,
            'observer_tool_dispatches':delta,'source_revision':revision,'image_id':binding['image_id'],
            'isolation':isolation,'case':proof,'runtime_diagnostics':diagnostics,
            'model_requests':0,'provider_requests':0,'case_payloads_sent':0,
            'allowed_model_proxy_tunnels':proxy.get('allowed'),'cleanup_ok':not cleanup_errors,
            'temporary_directory_exists':runtime.temp.exists()},stream,indent=2,sort_keys=True)
        stream.write('\n')
    return 0 if passed else 2


if __name__=='__main__':raise SystemExit(main())
