"""Loopback TLS Nginx buffering/timeouts probe; synthetic counting upstream."""
import hashlib,json,os,socket,ssl,subprocess,tempfile,threading,time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
REPO=Path(__file__).resolve().parents[2]
records=[]
class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body=self.rfile.read(int(self.headers.get('Content-Length','0')))
        records.append(len(body))
        self.send_response(200);self.send_header('Content-Length','2');self.end_headers();self.wfile.write(b'{}')
    def log_message(self,*args):pass
server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
proc=None;sockets=[]
report={'schema_version':'nginx_resource_boundary_probe.v1','scope':'real loopback Nginx TLS, synthetic upstream; diagnostic client timeouts=1s and limit_conn=1; not Compose qualification','production_changed':False}
try:
 with tempfile.TemporaryDirectory(prefix='traceguard-nginx-bounds-') as directory:
    root=Path(directory)
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(root/'key.pem'),'-out',str(root/'cert.pem'),'-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,capture_output=True)
    original=(REPO/'deploy/nginx/traceguard.conf').read_text()
    config=f'pid {root}/nginx.pid;\nerror_log {root}/error.log;\n'+original
    config=config.replace('http {',f'http {{\n access_log off; client_header_timeout 1s; client_body_timeout 1s;\n'+''.join(f' {name}_temp_path {root}/{name};\n' for name in ['client_body','proxy','fastcgi','uwsgi','scgi']))
    config=config.replace('listen 8443 ssl;',f'listen 127.0.0.1:{port} ssl;').replace('limit_conn traceguard_conn 100;','limit_conn traceguard_conn 1;')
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
    def status(s):
        try:raw=s.recv(4096)
        except (OSError,ssl.SSLError):return None
        return int(raw.split()[1]) if raw.startswith(b'HTTP/') else None
    # Incomplete headers don't enter limit_conn accounting.
    incomplete=[connect() for _ in range(3)]
    for s in incomplete:s.sendall(b'POST /mcp HTTP/1.1\r\nHost: localhost\r\nX-Test: ')
    complete=connect();complete.sendall(b'POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}')
    report['complete_request_while_three_headers_incomplete_status']=status(complete)
    report['incomplete_header_timeout_statuses']=[status(s) for s in incomplete]
    for s in sockets:s.close()
    time.sleep(.2)
    before=len(records)
    body=connect();body.sendall(b'POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8\r\nConnection: close\r\n\r\n')
    start=time.monotonic()
    for byte in b'{      }'[:-1]:body.sendall(bytes([byte]));time.sleep(.25)
    report['upstream_requests_before_body_complete']=len(records)-before
    body.sendall(b'}')
    report['slow_body_status']=status(body);report['slow_body_total_seconds']=time.monotonic()-start
    report['upstream_requests_after_body_complete']=len(records)-before
    body.close();time.sleep(.2)
    # A complete header + incomplete body does count toward the per-IP limit.
    held=connect();held.sendall(b'POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\nx');time.sleep(.1)
    denied=connect();denied.sendall(b'POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}')
    report['second_body_request_at_limit_status']=status(denied)
    report['source_config_sha256']=hashlib.sha256(original.encode()).hexdigest()
finally:
 for s in sockets:s.close()
 if proc is not None:
    proc.terminate()
    try:proc.wait(timeout=5)
    except subprocess.TimeoutExpired:proc.kill();proc.wait()
 server.shutdown();server.server_close();thread.join(timeout=2)
 report['cleanup']={'nginx_stopped':proc is None or proc.poll() is not None,'upstream_thread_stopped':not thread.is_alive()}
assert report['complete_request_while_three_headers_incomplete_status']==200,report
assert report['upstream_requests_before_body_complete']==0 and report['upstream_requests_after_body_complete']==1,report
assert report['slow_body_status']==200 and report['slow_body_total_seconds']>1,report
assert report['second_body_request_at_limit_status']==503,report
(REPO/'reports/nginx-resource-boundaries-20260920.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report))
