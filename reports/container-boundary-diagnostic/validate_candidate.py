"""Validate generated structure and native proxy syntax, never start containers."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import socket
import tempfile

REPO=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('guard_render',REPO/'deploy/upload-guard/render.py')
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
with tempfile.TemporaryDirectory(prefix='traceguard-upload-config-') as directory:
    root=Path(directory)
    model=module.render(root)
    assert not model['services']['reverse-proxy'].get('ports')
    assert model['services']['upload-guard']['ports']
    assert 'upload_hop' not in model['services']['mcp-backend-proxy']['networks']
    assert 'edge' not in model['services']['reverse-proxy']['networks']
    assert ':?' in model['services']['upload-guard']['mem_limit']
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(root/'key'),'-out',str(root/'cert'),'-subj','/CN=localhost'],check=True,capture_output=True)
    (root/'bundle').write_bytes((root/'cert').read_bytes()+(root/'key').read_bytes())
    (root/'bundle').chmod(0o600)
    haproxy=(root/'haproxy.cfg').read_text().replace('/run/upload-guard/frontend.pem',str(root/'bundle')).replace('/run/upload-guard/upstream-ca.pem',str(root/'cert'))
    (root/'native-haproxy.cfg').write_text(haproxy)
    env={**os.environ,'TRACEGUARD_UPLOAD_UPSTREAM_NAME':'localhost','LD_LIBRARY_PATH':'/tmp/traceguard-haproxy-probe/root/usr/lib/x86_64-linux-gnu'}
    subprocess.run(['/tmp/traceguard-haproxy-probe/root/usr/sbin/haproxy','-c','-f',str(root/'native-haproxy.cfg')],env=env,check=True,capture_output=True)
    nginx=(root/'nginx.conf').read_text().replace('/etc/nginx/tls/fullchain.pem',str(root/'cert')).replace('/etc/nginx/tls/privkey.pem',str(root/'key'))
    nginx=f'pid {root}/nginx.pid;\nerror_log {root}/error.log;\n'+nginx
    nginx=nginx.replace('http {',f'http {{\n access_log off;\n'+''.join(f' {n}_temp_path {root}/{n};\n' for n in ['client_body','proxy','fastcgi','uwsgi','scgi']))
    for host in ['traceguard-control-plane:8765']+[f'traceguard-gateway-{i}:8080' for i in (1,2,3)]:nginx=nginx.replace(host,'127.0.0.1:8080')
    with socket.socket() as reserved:
        reserved.bind(('127.0.0.1',0)); port=reserved.getsockname()[1]
    nginx=nginx.replace('listen 172.30.254.3:8443','listen 127.0.0.1:'+str(port))
    (root/'native-nginx.conf').write_text(nginx)
    subprocess.run(['/tmp/traceguard-acceptance-binaries/root/usr/sbin/nginx','-t','-p',str(root)+'/', '-c',str(root/'native-nginx.conf'),'-e','stderr'],env={**os.environ,'LD_LIBRARY_PATH':'/tmp/traceguard-acceptance-binaries/root/usr/lib/x86_64-linux-gnu'},check=True)
report={'schema_version':'upload_guard_candidate_validation.v1','standalone_model_checks':5,'haproxy_native_syntax_passed':True,'nginx_native_syntax_passed':True,'docker_compose_rendered':False,'container_started':False,'initial_check_note':'Native nginx -t confirmed syntax but failed binding the absent container IP; repeated with loopback listener substitution.','limitations':['Native syntax checks substitute temporary certificate paths, loopback listener and gateway DNS endpoints','Image runtime, Compose interpolation and private bind reachability remain untested','Shared backend/gateway networks still permit potential internal bypass','No cgroup memory limit is selected or certified'],'source_sha256':{n:hashlib.sha256((REPO/n).read_bytes()).hexdigest() for n in ['docker-compose.yml','deploy/nginx/traceguard.conf','deploy/upload-guard/render.py','deploy/upload-guard/haproxy.cfg']}}
(REPO/'reports/upload-guard-candidate-validation-20260921.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report))
