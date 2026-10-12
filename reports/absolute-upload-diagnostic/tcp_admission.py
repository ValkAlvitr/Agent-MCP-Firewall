"""Real TLS HAProxy absolute body wait and buffer-full bypass experiment."""
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO=Path(__file__).resolve().parents[2]
BINARY=Path('/tmp/traceguard-haproxy-probe/root/usr/sbin/haproxy')
ENV={**os.environ,'LD_LIBRARY_PATH':'/tmp/traceguard-haproxy-probe/root/usr/lib/x86_64-linux-gnu'}
import sys
sys.path.insert(0,str(REPO))
from traceguard.gateway_http import GatewayHTTPServer, build_gateway_handler
from tests.test_gateway_http import FakeBackend
fixture=tempfile.TemporaryDirectory(prefix='traceguard-upload-integration-')
fixture_root=Path(fixture.name)
token='a'*48
credentials=fixture_root/'clients.json'
credentials.write_text(json.dumps({'clients':[{'client_id':'fixture','token_sha256':hashlib.sha256(token.encode()).hexdigest(),'user_request':'Inspect project configuration','workspace_root':str(fixture_root)}]}))
credentials.chmod(0o600)
audit_down=False
def audit():
    if audit_down:raise RuntimeError('synthetic audit outage')
    return (None,None,False)
handler=build_gateway_handler(endpoint='http://unused.invalid',policy_path=str(REPO/'policies/default.yaml'),credentials_path=str(credentials),backend_factory=FakeBackend,audit_session=audit)
hold_entered=threading.Event()
hold_release=threading.Event()
original_get=handler.do_GET
def probe_get(self):
    if self.path=='/quota-hold':
        hold_entered.set()
        hold_release.wait(2)
        self.path='/health'
    original_get(self)
handler.do_GET=probe_get
server=GatewayHTTPServer(('127.0.0.1',0),handler,max_connections=8)
def executed():return sum(len(b.calls) for b in FakeBackend.created)
nginx=None
thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
report={'schema_version':'absolute_upload_tcp_admission.v1','scope':'Loopback TLS HAProxy -> verified TLS Nginx -> actual authenticated gateway; fake MCP backend and injected audit checkout failure; not PostgreSQL or Compose qualification','production_changed':False,'runs':[]}
try:
 with tempfile.TemporaryDirectory(prefix='traceguard-upload-deadline-') as directory:
    root=Path(directory)
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(root/'key'),'-out',str(root/'cert'),'-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,capture_output=True)
    (root/'bundle').write_bytes((root/'cert').read_bytes()+(root/'key').read_bytes())
    (root/'bundle').chmod(0o600)
    context=ssl.create_default_context(cafile=str(root/'cert'))
    with socket.socket() as reserve:reserve.bind(('127.0.0.1',0));nginx_port=reserve.getsockname()[1]
    original=(REPO/'deploy/nginx/traceguard.conf').read_text()
    config=f'pid {root}/nginx.pid;\nerror_log {root}/nginx-error.log;\n'+original
    config=config.replace('http {',f'http {{\n log_format identity "$remote_addr"; access_log {root}/identity.log identity;\n'+''.join(f' {name}_temp_path {root}/{name};\n' for name in ['client_body','proxy','fastcgi','uwsgi','scgi']))
    config=config.replace('listen 8443 ssl;',f'listen 127.0.0.1:{nginx_port} ssl proxy_protocol;\n set_real_ip_from 127.0.0.1;\n real_ip_header proxy_protocol;')
    config=config.replace('limit_conn traceguard_conn 100;', 'limit_conn traceguard_conn 1;')
    config=config.replace('/etc/nginx/tls/fullchain.pem',str(root/'cert')).replace('/etc/nginx/tls/privkey.pem',str(root/'key'))
    for name in ['traceguard-control-plane:8765']+[f'traceguard-gateway-{i}:8080' for i in (1,2,3)]:config=config.replace(name,f'127.0.0.1:{server.server_port}')
    (root/'nginx.conf').write_text(config)
    args=['/tmp/traceguard-acceptance-binaries/root/usr/sbin/nginx','-e','stderr','-p',str(root)+'/', '-c',str(root/'nginx.conf')]
    nenv={**os.environ,'LD_LIBRARY_PATH':'/tmp/traceguard-acceptance-binaries/root/usr/lib/x86_64-linux-gnu'}
    subprocess.run(args+['-t'],env=nenv,check=True,capture_output=True)
    nginx=subprocess.Popen(args+['-g','daemon off;'],env=nenv,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(60):
        try:
            with socket.create_connection(('127.0.0.1',nginx_port),timeout=1):pass
            break
        except OSError:time.sleep(.05)
    for label,bufsize,guard in [('guarded-large-buffer',2097152,True)]:
        with socket.socket() as reserve:reserve.bind(('127.0.0.1',0));port=reserve.getsockname()[1]
        rules="""    acl mcp_upload path -m str /mcp
    acl upload_method method POST
    http-request deny deny_status 503 if { sc_conn_cur(0) gt 2 }
    http-request deny deny_status 400 if mcp_upload upload_method { req.hdr(transfer-encoding) -m found }
    http-request deny deny_status 400 if mcp_upload upload_method !{ req.hdr(content-length) -m found }
    http-request deny deny_status 413 if mcp_upload upload_method { req.body_size gt 1048576 }
    http-request set-var(txn.expected) req.body_size if mcp_upload upload_method
    http-request wait-for-body time 400ms if mcp_upload upload_method
    http-request deny deny_status 400 if mcp_upload upload_method { req.body_len,sub(txn.expected) lt 0 }
"""
        config=f'''global
    maxconn 16
    nbthread 1
    tune.bufsize {bufsize}
defaults
    mode http
    timeout connect 1s
    timeout client 2s
    timeout server 2s
    timeout http-request 1s
    timeout http-keep-alive 1s
frontend upload
    stick-table type ip size 1000 expire 10s store conn_cur
    tcp-request connection track-sc0 src
    tcp-request connection reject if {{ sc_conn_cur(0) gt 2 }}
    bind 127.0.0.1:{port} ssl crt {root}/bundle alpn http/1.1
{rules}    default_backend upstream
backend upstream
    server edge 127.0.0.1:{nginx_port} ssl verify required ca-file {root}/cert verifyhost localhost sni str(localhost) send-proxy-v2
'''
        path=root/'haproxy.cfg';path.write_text(config)
        check=subprocess.run([str(BINARY),'-c','-f',str(path)],env=ENV,capture_output=True,text=True)
        if check.returncode:raise RuntimeError(check.stderr)
        process=subprocess.Popen([str(BINARY),'-db','-f',str(path)],env=ENV,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        sockets=[]
        def connect(source=None):
            s=context.wrap_socket(socket.create_connection(('127.0.0.1',port),timeout=3,source_address=(source,0) if source else None),server_hostname='localhost');sockets.append(s);return s
        def packet(n,extra=''):
            return f'POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: {n}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nConnection: close\r\n{extra}\r\n'.encode()
        def response(s):
            data=b''
            while b'\r\n' not in data:
                chunk=s.recv(4096)
                if not chunk:break
                data+=chunk
            return int(data.split()[1]) if data.startswith(b'HTTP/') else None
        valid=json.dumps({'jsonrpc':'2.0','id':1,'method':'initialize'}).encode()
        row={'variant':label,'buffer_bytes':bufsize,'completeness_guard':guard}
        try:
            for _ in range(60):
                try:s=connect();s.close();break
                except OSError:time.sleep(.05)
            # Partial body larger than the default HAProxy buffer.
            before=executed();s=connect();started=time.monotonic()
            s.sendall(packet(100000)+b'x'*32000)
            stop=threading.Event()
            def drip():
                while not stop.wait(.04):
                    try:s.sendall(b'x')
                    except OSError:return
            sender=threading.Thread(target=drip,daemon=True);sender.start()
            try:
                if not guard:
                    time.sleep(.7)
                    row['upstream_before_body_complete']=executed()-before
                    row['status']=None
                else:
                    row['status']=response(s)
                    row['upstream_before_body_complete']=executed()-before
                row['elapsed_seconds']=round(time.monotonic()-started,3)
            finally:stop.set();sender.join(2);s.close()
            if guard:
                s=connect();s.sendall(packet(len(valid))+valid);row['recovery_status']=response(s);s.close()
            if bufsize==2097152:
                before=executed()
                s=connect();s.sendall(packet(1048577));row['oversize_status']=response(s);s.close()
                row['oversize_upstream_calls']=executed()-before
                s=connect();s.sendall(packet(1048576)+valid+b' '*(1048576-len(valid)));row['max_body_status']=response(s);s.close()
                s=connect();s.sendall(packet(2,'Transfer-Encoding: chunked\r\n')+b'0\r\n\r\n');row['transfer_encoding_status']=response(s);s.close()
            import http.client
            client=http.client.HTTPSConnection('localhost',port,context=context,timeout=3)
            h={'Authorization':'Bearer '+token,'Content-Type':'application/json'}
            client.request('POST','/mcp',valid,h)
            reply=client.getresponse();sid=reply.getheader('Mcp-Session-Id');reply.read()
            assert reply.status==200 and sid
            h['Mcp-Session-Id']=sid
            statuses=[]
            for number in range(3):
                client.request('POST','/mcp',json.dumps({'jsonrpc':'2.0','id':number+2,'method':'tools/list'}),h)
                reply=client.getresponse();reply.read();statuses.append(reply.status)
            client.close()
            row['session_request_statuses']=statuses
            def simple(method,path,source=None,extra=''):
                sock=connect(source)
                sock.sendall((f'{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n'+extra+'\r\n').encode())
                code=response(sock);sock.close();return code
            row['get_health_status']=simple('GET','/health')
            row['get_mcp_status']=simple('GET','/mcp')
            row['delete_session_status']=simple('DELETE','/mcp',extra=f'Mcp-Session-Id: {sid}\r\n')
            row['deleted_session_status']=simple('DELETE','/mcp',extra=f'Mcp-Session-Id: {sid}\r\n')
            row['unknown_route_status']=simple('GET','/unknown')
            # Hold a completed request inside a synthetic gateway health handler.
            held=connect();held.sendall(b'GET /quota-hold HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
            assert hold_entered.wait(2)
            row['nginx_same_ip_at_limit']=simple('GET','/health',extra='X-Forwarded-For: 127.0.0.2\r\n')
            row['nginx_other_ip_at_limit']=simple('GET','/health',source='127.0.0.2')
            hold_release.set();row['held_request_status']=response(held);held.close();time.sleep(.1)
            row['nginx_after_release']=simple('GET','/health')
            # Incomplete headers are not counted by Nginx, but HAProxy tracks TCP clients.
            held_a=connect();held_b=connect();time.sleep(.05)
            rejected=[]
            for _ in range(8):
                try:
                    unexpected=connect();unexpected.close();rejected.append('handshake_succeeded')
                except (ssl.SSLError,ConnectionResetError) as error:
                    rejected.append(type(error).__name__)
            row['front_excess_tls_outcomes']=rejected
            # Also exercise pre-handshake clients that send no TLS bytes.
            held_a.close();held_b.close();time.sleep(.1)
            held_a=socket.create_connection(('127.0.0.1',port),timeout=2)
            held_b=socket.create_connection(('127.0.0.1',port),timeout=2)
            sockets.extend([held_a,held_b]);time.sleep(.05)
            extra=socket.create_connection(('127.0.0.1',port),timeout=2)
            try:
                row['front_pre_handshake_excess_closed']=extra.recv(1)==b''
            except ConnectionResetError:
                row['front_pre_handshake_excess_closed']=True
            finally:extra.close()
            row['front_other_ip_at_limit']=simple('GET','/health',source='127.0.0.2')
            held_a.close();held_b.close();time.sleep(.1)
            row['front_after_release']=simple('GET','/health')
            before=executed()
            s=connect();s.sendall((packet(len(valid))+valid).replace(token.encode(),b'invalid'))
            row['invalid_auth_status']=response(s);s.close()
            row['invalid_auth_backend_calls']=executed()-before
            audit_down=True
            before=executed();s=connect();s.sendall(packet(len(valid))+valid)
            row['audit_outage_status']=response(s);s.close()
            row['audit_outage_backend_calls']=executed()-before
            audit_down=False
            s=connect(source='127.0.0.2');s.sendall(packet(len(valid),'X-Forwarded-For: 203.0.113.123\r\nX-Real-IP: 203.0.113.123\r\n')+valid)
            row['second_source_status']=response(s);s.close()
            time.sleep(.1)
            identities=(root/'identity.log').read_text().splitlines()
            row['source_ip_preserved']= '127.0.0.2' in identities
            row['spoofed_forwarded_ip_ignored']= '203.0.113.123' not in identities
            process.terminate();process.wait(timeout=5)
            path.write_text(config.replace('verifyhost localhost','verifyhost wrong.invalid').replace('sni str(localhost)','sni str(wrong.invalid)'))
            process=subprocess.Popen([str(BINARY),'-db','-f',str(path)],env=ENV,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            for _ in range(60):
                try:s=connect();s.close();break
                except OSError:time.sleep(.05)
            before=executed()
            s=connect();s.settimeout(6);s.sendall(packet(len(valid))+valid)
            row['wrong_upstream_tls_hostname_status']=response(s);s.close()
            row['wrong_upstream_tls_hostname_backend_calls']=executed()-before
        finally:
            for s in sockets:s.close()
            process.terminate();process.wait(timeout=5)
        report['runs'].append(row)
finally:
 if nginx is not None:
    nginx.terminate();nginx.wait(timeout=5)
 server.shutdown();server.server_close();thread.join(2)
 handler.close_sessions();fixture.cleanup()
report['tls_negative_control_note']='Changing verifyhost alone left SNI=localhost and returned 200. HAProxy uses SNI as verification name when provided; corrected negative control changes both SNI and verifyhost.'
report['binary_sha256']=hashlib.sha256(BINARY.read_bytes()).hexdigest()
report['cleanup_complete']=not thread.is_alive()
c=report['runs'][0]
assert len(c['front_excess_tls_outcomes'])==8 and all(v in ['SSLEOFError','ConnectionResetError','SSLError'] for v in c['front_excess_tls_outcomes']),report
assert c['front_pre_handshake_excess_closed'],report
expected={'get_health_status':200,'get_mcp_status':405,'delete_session_status':200,'deleted_session_status':404,'unknown_route_status':404,'nginx_same_ip_at_limit':503,'nginx_other_ip_at_limit':200,'held_request_status':200,'nginx_after_release':200,'front_other_ip_at_limit':200,'front_after_release':200}
for key,value in expected.items():assert c[key]==value,(key,report)
report['route_quota_checks_passed']=len(expected)
assert c['session_request_statuses']==[200,200,200],report
assert c['wrong_upstream_tls_hostname_status']==503 and c['wrong_upstream_tls_hostname_backend_calls']==0,report
assert c['status']==408 and c['upstream_before_body_complete']==0 and c['elapsed_seconds']<1,report
assert c['max_body_status']==200 and c['oversize_status']==413 and c['oversize_upstream_calls']==0 and c['transfer_encoding_status']==400 and c['recovery_status']==200,report
assert c['invalid_auth_status']==401 and c['invalid_auth_backend_calls']==0,report
assert c['audit_outage_status']==502 and c['audit_outage_backend_calls']==0,report
assert c['second_source_status']==200 and c['source_ip_preserved'] and c['spoofed_forwarded_ip_ignored'],report
(REPO/'reports/absolute-upload-tcp-admission-20260921.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report))
