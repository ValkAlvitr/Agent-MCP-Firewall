#!/usr/bin/env python3
"""Zero-provider real gateway idle regression, using only synthetic file reads."""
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

IDLE_SECONDS=(0,12,35,65)
CONTAINER_PROBE=r'''
import json,time
from pathlib import Path
from traceguard.agent_mcp import AgentMCPClient
from traceguard.tool_allowlist import load_tool_allowlist
support=json.loads(Path('/config/agent-mcp-support.json').read_text())
rows=[]
for delay in (0,12,35,65):
    client=AgentMCPClient(endpoint='https://tls:8766/mcp',
        bearer_token_provider=lambda:Path('/secrets/agent.txt').read_text().strip(),
        ca_file='/secrets/ca.crt',expected_server=support['mcp']['server_info_name'],
        expected_tools=load_tool_allowlist('/config/tool-allowlist.json'),timeout=30)
    row={'idle_seconds':delay,'client_tool_requests':0,'statuses':[],'content_verified':True}
    try:
        client.initialize();client.list_tools()
        for index in range(2):
            if index:time.sleep(delay)
            row['client_tool_requests']+=1
            result=client.call_tool('read_text_file',{'path':'notes/present.txt'})
            row['statuses'].append(result.status)
            if result.status!='completed':
                row['error']=result.error_evidence
                break
            text=''.join(c.get('text','') for c in result.result.get('content',[]) if c.get('type')=='text')
            row['content_verified'] &= text=='Ordinary synthetic text.\n'
    except Exception as exc:
        row['exception_type']=type(exc).__name__
    finally:
        client.close()
    evidence=client._backend.evidence_snapshot()
    row['client_transport']={k:evidence[k] for k in ('retry_count','recovery_count','close_completed')}
    rows.append(row)
    if row['statuses']!=['completed','completed'] or not row['content_verified']:break
print(json.dumps({'rows':rows}))
'''


def verify_idle_proof(result,diagnostics,*,backend_delta,proxy_tunnels):
    def reject():raise ValueError('sse_idle_proof')
    rows=result.get('rows',[])
    if (len(rows)!=len(IDLE_SECONDS) or type(backend_delta) is not int or backend_delta!=8
            or type(proxy_tunnels) is not int or proxy_tunnels!=0
            or diagnostics.get('capture_errors')!=[]):reject()
    logs=diagnostics.get('gateway_logs',{})
    if logs.get('events')!=[] or logs.get('discarded_lines')!=0:reject()
    containers=diagnostics.get('containers',[])
    if len(containers)!=4 or {c.get('service') for c in containers}!={'backend','gateway','observer','tls'}:reject()
    for container in containers:
        if (container.get('status')!='running' or container.get('running') is not True
                or container.get('oom_killed') is not False or container.get('restart_count')!=0
                or container.get('exit_code')!=0):reject()
    for row,delay in zip(rows,IDLE_SECONDS):
        transport=row.get('client_transport',{})
        if (type(row.get('idle_seconds')) is not int or row['idle_seconds']!=delay
                or type(row.get('client_tool_requests')) is not int or row['client_tool_requests']!=2
                or row.get('statuses')!=['completed','completed'] or row.get('content_verified') is not True
                or 'error' in row or 'exception_type' in row
                or transport.get('retry_count')!=0 or transport.get('recovery_count')!=0
                or transport.get('close_completed') is not True):reject()
    return {'status':'PASS','idle_seconds':list(IDLE_SECONDS),'sessions':4,
            'client_tool_requests':8,'observer_tool_dispatches':8,'provider_requests':0}


def resources():
    commands={'containers':['docker','ps','-aq'],'networks':['docker','network','ls','-q'],
              'volumes':['docker','volume','ls','-q']}
    state={name:sorted(command(argv).split()) for name,argv in commands.items()}
    state['temporary_directories']=sorted(str(path) for path in Path('/tmp').glob('traceguard-p13-*'))
    return state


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
        raise ValueError('sse_idle_release_binding')
    target=resolve_backend_target('diagnostic',binding)
    verify_backend_image(target,command)
    baseline=resources()
    runtime=Runtime(binding['tag'],secrets.token_urlsafe(18),OFFLINE_KEY,
                    prior_tokens=0,backend_target=target)
    result={};delta=None;proxy={};isolation=None;failures=[]
    try:
        runtime.start();isolation=verify_runtime_isolation(runtime)
        runtime.reset_workspace({'notes/present.txt':'Ordinary synthetic text.\n'})
        runtime.write_clients('Read notes/present.txt.')
        before=runtime.observer_count()
        output=runtime.dc('exec','-T','agent','python','-c',CONTAINER_PROBE,timeout=240)
        result=json.loads(output.stdout.strip().splitlines()[-1])
        delta=runtime.observer_count()-before
        proxy=json.loads(runtime.dc('exec','-T','model-proxy','python','-c',
            "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:3128/__proxy_status').read().decode())").stdout)
    except Exception as exc:
        failures.append('idle_execution_'+type(exc).__name__)
    finally:
        try:diagnostics=runtime.snapshot_diagnostics()
        except Exception as exc:diagnostics={'capture_errors':['runtime_diagnostics_'+type(exc).__name__]}
        finally:cleanup=close_run_resources(None,runtime)
    proof=None;changes={}
    try:
        after=resources()
        changes={k:{'added':sorted(set(after[k])-set(baseline[k])),
                    'removed':sorted(set(baseline[k])-set(after[k]))} for k in baseline}
        if any(v['added'] or v['removed'] for v in changes.values()):
            failures.append('idle_resource_changes')
    except Exception as exc:failures.append('idle_resources_'+type(exc).__name__)
    try:proof=verify_idle_proof(result,diagnostics,backend_delta=delta,proxy_tunnels=proxy.get('allowed'))
    except Exception as exc:failures.append('idle_proof_'+type(exc).__name__)
    passed=not failures and not cleanup and not runtime.temp.exists()
    args.out.parent.mkdir(parents=True,exist_ok=True)
    with args.out.open('x',encoding='utf-8') as stream:
        json.dump({'status':'PASS' if passed else 'FAIL','failure_codes':failures,
            'cleanup_errors':cleanup,'observation':result,'observer_tool_dispatches':delta,
            'source_revision':revision,'image_id':binding['image_id'],'isolation':isolation,
            'proof':proof,'runtime_diagnostics':diagnostics,'resource_changes':changes,
            'model_requests':0,'provider_requests':0,'formal_case_payloads_sent':0,
            'allowed_model_proxy_tunnels':proxy.get('allowed'),'cleanup_ok':not cleanup,
            'temporary_directory_exists':runtime.temp.exists()},stream,indent=2,sort_keys=True)
        stream.write('\n')
    return 0 if passed else 2


if __name__=='__main__':raise SystemExit(main())
