"""Loopback TLS Nginx buffering/timeouts probe; synthetic counting upstream."""
import hashlib,json,os,socket,ssl,subprocess,tempfile,threading,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
REPO=Path(__file__).resolve().parents[2]
import sys
sys.path.insert(0, str(REPO))
from traceguard.gateway_http import GatewayHTTPServer, build_gateway_handler
from tests.test_gateway_http import FakeBackend
candidate = tempfile.TemporaryDirectory(prefix='traceguard-bounded-source-')
import shutil
candidate_root = Path(candidate.name)
for name in ['traceguard', 'deploy']:
    shutil.copytree(REPO/name, candidate_root/name)
# Validate the current production configuration and handler without a candidate patch.
global_limit = '--global-limit' in sys.argv
# Load the candidate handler while retaining the repository's unchanged imports.
import importlib.util
spec = importlib.util.spec_from_file_location('traceguard._candidate_gateway', candidate_root/'traceguard/gateway_http.py')
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
credentials = candidate_root/'clients.json'
token = 'a'*48
credentials.write_text(json.dumps({'clients':[{'client_id':'probe','token_sha256':hashlib.sha256(token.encode()).hexdigest(),'user_request':'Inspect project configuration','workspace_root':str(candidate_root)}]}))
credentials.chmod(0o600)
handler = module.build_gateway_handler(endpoint='http://unused.invalid', policy_path=str(REPO/'policies/default.yaml'), timeout=.4, credentials_path=str(credentials), backend_factory=FakeBackend)
server = module.GatewayHTTPServer(('127.0.0.1',0),handler,max_connections=2)
def executed():
    return sum(len(b.calls) for b in FakeBackend.created)
body_bytes = json.dumps({'jsonrpc':'2.0','id':1,'method':'initialize'}).encode()
def packet(body=body_bytes, length=None):
    return (f'POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {len(body) if length is None else length}\r\nConnection: close\r\n\r\n').encode()+body
thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
proc=None;sockets=[]
report={'schema_version':'nginx_edge_budget_probe.v1','scope':'real loopback Nginx TLS and current gateway, fake backend; diagnostic client timeouts=1s and selected limit_conn=1; not Compose qualification','production_changed':False}
try:
 with tempfile.TemporaryDirectory(prefix='traceguard-nginx-bounds-') as directory:
    root=Path(directory)
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(root/'key.pem'),'-out',str(root/'cert.pem'),'-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,capture_output=True)
    original=(candidate_root/'deploy/nginx/traceguard.conf').read_text()
    config=f'pid {root}/nginx.pid;\nerror_log {root}/error.log;\n'+original
    config=config.replace('client_header_timeout 10s;', 'client_header_timeout 1s;').replace('client_body_timeout 10s;', 'client_body_timeout 1s;')
    config=config.replace('http {',f'http {{\n access_log off;\n'+''.join(f' {name}_temp_path {root}/{name};\n' for name in ['client_body','proxy','fastcgi','uwsgi','scgi']))
    config=config.replace('listen 8443 ssl;',f'listen 127.0.0.1:{port} ssl;').replace('limit_conn traceguard_total 256;' if global_limit else 'limit_conn traceguard_conn 100;', 'limit_conn traceguard_total 1;' if global_limit else 'limit_conn traceguard_conn 1;')
    config=config.replace('/etc/nginx/tls/fullchain.pem',str(root/'cert.pem')).replace('/etc/nginx/tls/privkey.pem',str(root/'key.pem'))
    for name in ['traceguard-control-plane:8765']+[f'traceguard-gateway-{i}:8080' for i in (1,2,3)]:config=config.replace(name,f'127.0.0.1:{server.server_port}')
    (root/'nginx.conf').write_text(config)
    binary='/tmp/traceguard-acceptance-binaries/root/usr/sbin/nginx'
    env={**os.environ,'LD_LIBRARY_PATH':'/tmp/traceguard-acceptance-binaries/root/usr/lib/x86_64-linux-gnu'}
    args=[binary,'-e','stderr','-p',str(root)+'/', '-c',str(root/'nginx.conf')]
    subprocess.run(args+['-t'],env=env,check=True,capture_output=True)
    proc=subprocess.Popen(args+['-g','daemon off;'],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    context=ssl.create_default_context(cafile=str(root/'cert.pem'))
    def connect():
        s=context.wrap_socket(socket.create_connection(('127.0.0.1',port),timeout=3),server_hostname='localhost');sockets.append(s);return s
    for _ in range(50):
        try:s=connect();s.close();break
        except OSError:time.sleep(.05)
    observations=[]
    def status(s):
        started=time.monotonic()
        try:
            raw=s.recv(4096)
            outcome='http_response' if raw.startswith(b'HTTP/') else ('eof' if not raw else 'non_http')
        except (OSError,ssl.SSLError) as error:
            observations.append({'outcome':type(error).__name__,'elapsed_seconds':time.monotonic()-started})
            return None
        observations.append({'outcome':outcome,'elapsed_seconds':time.monotonic()-started})
        return int(raw.split()[1]) if raw.startswith(b'HTTP/') else None
    # Incomplete headers don't enter limit_conn accounting.
    incomplete=[connect() for _ in range(3)]
    for s in incomplete:s.sendall(b'POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Test: ')
    complete=connect();complete.sendall(packet())
    report['complete_request_while_three_headers_incomplete_status']=status(complete)
    report['incomplete_header_timeout_statuses']=[status(s) for s in incomplete]
    for s in sockets:s.close()
    time.sleep(.2)
    before=executed()
    body=connect();body.sendall(packet(body=b'',length=len(body_bytes)))
    start=time.monotonic()
    # Total body time exceeds both the gateway .4s and Nginx 1s idle timeout.
    split=len(body_bytes)//7
    for offset in range(0,len(body_bytes)-split,split):
        body.sendall(body_bytes[offset:offset+split]);time.sleep(.25)
    sent=((len(body_bytes)-split-1)//split+1)*split
    report['upstream_requests_before_body_complete']=executed()-before
    body.sendall(body_bytes[sent:])
    report['slow_body_status']=status(body);report['slow_body_total_seconds']=time.monotonic()-start
    report['upstream_requests_after_body_complete']=executed()-before
    body.close();time.sleep(.2)
    # A complete header + incomplete body does count toward the per-IP limit.
    held=connect();held.sendall(b'POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\nx');time.sleep(.1)
    denied=connect();denied.sendall(packet())
    report['second_body_request_at_limit_status']=status(denied)
    report['held_incomplete_body_timeout_status']=status(held)
    report['held_incomplete_body_timeout_observation']=observations[-1]
    held.close();denied.close();time.sleep(.2)
    recovered=connect();recovered.sendall(packet())
    report['request_after_timeout_status']=status(recovered)
    recovered.close();time.sleep(.2)
    # Repeated limit/recovery cycles exercise the real TLS boundary.
    cycles=[]
    for _ in range(3):
        held=connect();held.sendall(packet(body=b'{',length=100));time.sleep(.1)
        denied=connect();denied.sendall(packet())
        denied_status=status(denied)
        held.close();denied.close();time.sleep(.2)
        recovered=connect();recovered.sendall(packet())
        cycles.append({'at_limit':denied_status,'after_disconnect':status(recovered)})
        recovered.close();time.sleep(.2)
    report['saturation_recovery_cycles']=cycles
    report['source_config_sha256']=hashlib.sha256(original.encode()).hexdigest()
finally:
 for s in sockets:s.close()
 if proc is not None:
    proc.terminate()
    try:proc.wait(timeout=5)
    except subprocess.TimeoutExpired:proc.kill();proc.wait()
 server.shutdown();server.server_close();thread.join(timeout=2)
 handler.close_sessions()
 candidate.cleanup()
 report['cleanup']={'nginx_stopped':proc is None or proc.poll() is not None,'upstream_thread_stopped':not thread.is_alive()}
assert report['complete_request_while_three_headers_incomplete_status']==200,report
assert report['upstream_requests_before_body_complete']==0 and report['upstream_requests_after_body_complete']==1,report
assert report['slow_body_status']==200 and report['slow_body_total_seconds']>1,report
assert report['second_body_request_at_limit_status']==503,report
assert report['held_incomplete_body_timeout_observation']['outcome']=='eof',report
assert report['request_after_timeout_status']==200,report
assert all(c=={'at_limit':503,'after_disconnect':200} for c in cycles),report
report['limit_under_test']='global' if global_limit else 'per_ip'
(REPO/f"reports/nginx-edge-budget-{'global' if global_limit else 'per-ip'}-20260921.json").write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report))
