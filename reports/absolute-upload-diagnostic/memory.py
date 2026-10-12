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
arrivals=[]
class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        arrivals.append(1)
        self.connection.settimeout(2)
        try:
            self.rfile.read(int(self.headers.get('Content-Length','0')))
            self.send_response(200);self.send_header('Content-Length','2');self.end_headers();self.wfile.write(b'{}')
        except OSError:pass
    def log_message(self,*args):pass
server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
report={'schema_version':'absolute_upload_memory.v1','scope':'Real loopback TLS HAProxy 2.8.16 and counting HTTP upstream; not Nginx/Compose or authenticated gateway integration','production_changed':False,'runs':[]}
try:
 with tempfile.TemporaryDirectory(prefix='traceguard-upload-deadline-') as directory:
    root=Path(directory)
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(root/'key'),'-out',str(root/'cert'),'-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,capture_output=True)
    (root/'bundle').write_bytes((root/'cert').read_bytes()+(root/'key').read_bytes())
    (root/'bundle').chmod(0o600)
    context=ssl.create_default_context(cafile=str(root/'cert'))
    for concurrency in [16,32,64]:
        label='memory-'+str(concurrency);bufsize=2097152;guard=True
        with socket.socket() as reserve:reserve.bind(('127.0.0.1',0));port=reserve.getsockname()[1]
        rules='''    http-request deny deny_status 400 if { req.hdr(transfer-encoding) -m found }
    http-request deny deny_status 400 unless { req.hdr(content-length) -m found }
    http-request deny deny_status 413 if { req.body_size gt 1048576 }
    http-request set-var(txn.expected) req.body_size
    http-request wait-for-body time 10s
'''
        if guard:rules+='    http-request deny deny_status 400 if { req.body_len,sub(txn.expected) lt 0 }\n'
        config=f'''global
    maxconn 128
    nbthread 1
    tune.bufsize {bufsize}
defaults
    mode http
    timeout connect 1s
    timeout client 10s
    timeout server 2s
    timeout http-request 1s
    timeout http-keep-alive 1s
frontend upload
    stick-table type ip size 10000 expire 30s store conn_cur
    tcp-request connection track-sc0 src
    tcp-request connection reject if {{ sc_conn_cur(0) gt 100 }}
    bind 127.0.0.1:{port} ssl crt {root}/bundle alpn http/1.1
{rules}    default_backend upstream
backend upstream
    server counter 127.0.0.1:{server.server_port}
'''
        path=root/'haproxy.cfg';path.write_text(config)
        check=subprocess.run([str(BINARY),'-c','-f',str(path)],env=ENV,capture_output=True,text=True)
        if check.returncode:raise RuntimeError(check.stderr)
        process=subprocess.Popen([str(BINARY),'-db','-f',str(path)],env=ENV,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        sockets=[]
        def connect():
            s=context.wrap_socket(socket.create_connection(('127.0.0.1',port),timeout=3),server_hostname='localhost');sockets.append(s);return s
        def packet(n,extra=''):
            return f'POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: {n}\r\nConnection: close\r\n{extra}\r\n'.encode()
        def response(s):
            data=b''
            while b'\r\n' not in data:
                chunk=s.recv(4096)
                if not chunk:break
                data+=chunk
            return int(data.split()[1]) if data.startswith(b'HTTP/') else None
        row={'variant':label,'buffer_bytes':bufsize,'completeness_guard':guard}
        try:
            for _ in range(60):
                try:s=connect();s.close();break
                except OSError:time.sleep(.05)
            def memory():
                values={}
                for line in Path(f'/proc/{process.pid}/status').read_text().splitlines():
                    if line.startswith(('VmRSS:','VmHWM:')):
                        key,value,*_=line.split();values[key.rstrip(':')]=int(value)
                return values
            time.sleep(.1)
            row['concurrency']=concurrency
            row['baseline_kib']=memory()
            row['cycles']=[]
            for cycle in range(3):
                before=len(arrivals)
                clients=[connect() for _ in range(concurrency)]
                idle=memory()
                started=time.monotonic()
                prefix=packet(1048576)+b'x'*1048575
                for client in clients:client.sendall(prefix)
                samples=[]
                for _ in range(25):
                    samples.append(memory()['VmRSS']);time.sleep(.2)
                elapsed=time.monotonic()-started
                assert elapsed<9,'fixture exceeded deadline before completing memory window'
                assert len(arrivals)==before,'incomplete upload dispatched'
                peak=max(samples)
                for client in clients:client.close()
                time.sleep(.3)
                after=memory()
                healthy=connect();healthy.sendall(packet(2)+b'{}')
                status=response(healthy);healthy.close()
                assert status==200
                row['cycles'].append({'cycle':cycle+1,'tls_idle_kib':idle,'sampled_peak_rss_kib':peak,'minimum_held_rss_kib':min(samples),'hold_seconds':round(elapsed,3),'after_close_kib':after,'incomplete_upstream_calls':len(arrivals)-before-1,'recovery_status':status})
            row['final_kib']=memory()
        finally:
            for s in sockets:s.close()
            process.terminate();process.wait(timeout=5)
        report['runs'].append(row)
finally:
 server.shutdown();server.server_close();thread.join(2)
report['binary_sha256']=hashlib.sha256(BINARY.read_bytes()).hexdigest()
report['cleanup_complete']=not thread.is_alive()
report['measurement']='Linux /proc process VmRSS and VmHWM for HAProxy only, sampled every 200ms; excludes client, upstream, kernel socket memory and container limits'
report['scope']='Real TLS HAProxy, fixed-length 1 MiB uploads with final byte withheld for about 5s, 3 cycles per concurrency; not full Nginx/PostgreSQL pipeline'
(REPO/'reports/absolute-upload-memory-20260921.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report))
