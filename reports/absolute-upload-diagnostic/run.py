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
report={'schema_version':'absolute_upload_probe.v1','scope':'Real loopback TLS HAProxy 2.8.16 and counting HTTP upstream; not Nginx/Compose or authenticated gateway integration','production_changed':False,'runs':[]}
try:
 with tempfile.TemporaryDirectory(prefix='traceguard-upload-deadline-') as directory:
    root=Path(directory)
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(root/'key'),'-out',str(root/'cert'),'-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,capture_output=True)
    (root/'bundle').write_bytes((root/'cert').read_bytes()+(root/'key').read_bytes())
    (root/'bundle').chmod(0o600)
    context=ssl.create_default_context(cafile=str(root/'cert'))
    for label,bufsize,guard in [('unsafe-small-buffer',16384,False),('guarded-small-buffer',16384,True),('guarded-large-buffer',2097152,True)]:
        with socket.socket() as reserve:reserve.bind(('127.0.0.1',0));port=reserve.getsockname()[1]
        rules='''    http-request deny deny_status 400 if { req.hdr(transfer-encoding) -m found }
    http-request deny deny_status 400 unless { req.hdr(content-length) -m found }
    http-request deny deny_status 413 if { req.body_size gt 1048576 }
    http-request set-var(txn.expected) req.body_size
    http-request wait-for-body time 400ms
'''
        if guard:rules+='    http-request deny deny_status 400 if { req.body_len,sub(txn.expected) lt 0 }\n'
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
            # Partial body larger than the default HAProxy buffer.
            before=len(arrivals);s=connect();started=time.monotonic()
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
                    row['upstream_before_body_complete']=len(arrivals)-before
                    row['status']=None
                else:
                    row['status']=response(s)
                    row['upstream_before_body_complete']=len(arrivals)-before
                row['elapsed_seconds']=round(time.monotonic()-started,3)
            finally:stop.set();sender.join(2);s.close()
            if guard:
                s=connect();s.sendall(packet(2)+b'{}');row['recovery_status']=response(s);s.close()
            if bufsize==2097152:
                before=len(arrivals)
                s=connect();s.sendall(packet(1048577));row['oversize_status']=response(s);s.close()
                row['oversize_upstream_calls']=len(arrivals)-before
                s=connect();s.sendall(packet(1048576)+b'x'*1048576);row['max_body_status']=response(s);s.close()
                s=connect();s.sendall(packet(2,'Transfer-Encoding: chunked\r\n')+b'0\r\n\r\n');row['transfer_encoding_status']=response(s);s.close()
        finally:
            for s in sockets:s.close()
            process.terminate();process.wait(timeout=5)
        report['runs'].append(row)
finally:
 server.shutdown();server.server_close();thread.join(2)
report['binary_sha256']=hashlib.sha256(BINARY.read_bytes()).hexdigest()
report['cleanup_complete']=not thread.is_alive()
a,b,c=report['runs']
assert a['upstream_before_body_complete']==1,report
assert b['status']==400 and b['upstream_before_body_complete']==0 and b['recovery_status']==200,report
assert c['status']==408 and c['upstream_before_body_complete']==0 and c['elapsed_seconds']<1,report
assert c['max_body_status']==200 and c['oversize_status']==413 and c['oversize_upstream_calls']==0 and c['transfer_encoding_status']==400 and c['recovery_status']==200,report
(REPO/'reports/absolute-upload-probe-20260921.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report))
