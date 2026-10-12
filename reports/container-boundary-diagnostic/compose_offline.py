"""Use the actual standalone Compose parser without a Docker daemon or real secrets."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

REPO=Path(__file__).resolve().parents[2]
BINARY=Path('/tmp/traceguard-compose-offline/root/usr/libexec/docker/cli-plugins/docker-compose')
spec=importlib.util.spec_from_file_location('guard_render',REPO/'deploy/upload-guard/render.py')
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
with tempfile.TemporaryDirectory(prefix='traceguard-compose-parser-') as directory:
    root=Path(directory)
    output=root/'candidate spaces'
    module.render(output)
    raw=(output/'compose.yaml').read_text()
    names=set(re.findall(r'\$\{([A-Z][A-Z0-9_]*)[:?]', raw))
    env={'PATH':os.environ['PATH'],'HOME':str(root),'COMPOSE_DISABLE_ENV_FILE':'1'}
    env.update({name:'synthetic' for name in names})
    for name in names:
        if name.endswith('_FILE') or name in ['TRACEGUARD_UPLOAD_TLS_BUNDLE','TRACEGUARD_UPLOAD_UPSTREAM_CA']:
            source=root/name.lower();source.write_text('synthetic placeholder\n');source.chmod(0o600);env[name]=str(source)
    env.update(TRACEGUARD_HTTP_PORT='18443',TRACEGUARD_UPLOAD_MEMORY_LIMIT='512m',
               TRACEGUARD_UPLOAD_IMAGE='haproxy@sha256:'+'0'*64,TRACEGUARD_UPLOAD_UPSTREAM_NAME='localhost',
               TRACEGUARD_MCP_BACKEND_ENDPOINT='http://mcp-backend-proxy:8089/mcp')
    command=[str(BINARY),'--project-directory',str(REPO),'-p','upload-guard-offline','--env-file','/dev/null','-f',str(output/'compose.yaml'),'config','--format','json']
    result=subprocess.run(command,env=env,capture_output=True,text=True)
    if result.returncode:
        raise RuntimeError('Offline Compose parsing failed: '+result.stderr)
    model=json.loads(result.stdout)
    services=model['services']
    assert [name for name,value in services.items() if value.get('ports')]==['upload-guard']
    proxy=services['reverse-proxy'];guard=services['upload-guard']
    assert not proxy.get('ports') and 'edge' not in proxy['networks']
    mount=next(v for v in guard['volumes'] if v['target']=='/usr/local/etc/haproxy/haproxy.cfg')
    assert mount['source']==str(output/'haproxy.cfg'),mount['source']
    assert all(not v['bind'].get('create_host_path',False) for v in guard['volumes'])
    assert services['traceguard-gateway-1']['build']['context']==str(REPO)
    assert int(guard['mem_limit'])==536870912
    failures={}
    for missing in ['TRACEGUARD_UPLOAD_IMAGE','TRACEGUARD_UPLOAD_MEMORY_LIMIT','TRACEGUARD_UPLOAD_TLS_BUNDLE','TRACEGUARD_UPLOAD_UPSTREAM_CA','TRACEGUARD_UPLOAD_UPSTREAM_NAME']:
        trial=dict(env);trial.pop(missing)
        failed=subprocess.run(command,env=trial,capture_output=True)
        assert failed.returncode!=0,missing
        failures[missing]=True
    version=subprocess.run([str(BINARY),'version','--short'],capture_output=True,text=True,check=True).stdout.strip()
report={'schema_version':'upload_guard_compose_offline.v1','compose_version':version,'actual_compose_parse_passed':True,'only_guard_publishes':True,'project_build_path_correct':True,'space_in_mount_path_preserved':True,'missing_inputs_rejected':failures,'synthetic_inputs_only':True,'container_started':False,'memory_limit_qualified':False,'note':'512m and zero image digest are parser fixtures only, not deployable or recommended values','source_sha256':{n:hashlib.sha256((REPO/n).read_bytes()).hexdigest() for n in ['deploy/upload-guard/render.py','deploy/upload-guard/haproxy.cfg','docker-compose.yml']}}
(REPO/'reports/upload-guard-compose-offline-20260921.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report))
