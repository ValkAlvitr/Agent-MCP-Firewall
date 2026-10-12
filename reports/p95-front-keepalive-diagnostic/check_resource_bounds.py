"""Bounded resource probes in a disposable candidate copy; no production edits."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

REPO=Path(__file__).resolve().parents[2]
code=r'''
import json,socket,threading,time,tempfile
from pathlib import Path
from traceguard.gateway_http import GatewayHTTPServer,build_gateway_handler
from tests.test_gateway_http import FakeBackend
import hashlib

with tempfile.TemporaryDirectory() as directory:
    root=Path(directory);token='a'*48
    credentials=root/'clients.json'
    credentials.write_text(json.dumps({'clients':[{'client_id':'probe','token_sha256':hashlib.sha256(token.encode()).hexdigest(),'user_request':'Read documentation','workspace_root':str(root)}]}));credentials.chmod(0o600)
    handler=build_gateway_handler(endpoint='http://unused',policy_path='policies/default.yaml',backend_factory=FakeBackend,credentials_path=str(credentials),timeout=.2,max_sessions=1)
    original=handler.setup
    def setup(self):
        original(self)
        self.connection.settimeout(.2)
    handler.setup=setup
    server=GatewayHTTPServer(('127.0.0.1',0),handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    sockets=[]
    try:
        # Headers and bodies arrive faster than per-read timeout, but total
        # elapsed time exceeds that timeout several times.
        slow=socket.create_connection(server.server_address,timeout=2);sockets.append(slow)
        start=time.monotonic()
        slow.sendall(b'POST /mcp HTTP/1.1\r\n'.decode('unicode_escape').encode())
        for _ in range(8):
            slow.sendall(b'X');time.sleep(.07)
        slow.sendall(b': a\r\n\r\n'.decode('unicode_escape').encode())
        response=slow.recv(4096)
        header_elapsed=time.monotonic()-start
        header_accepted=response.startswith(b'HTTP/1.1 401')
        # Authenticated body drip; invalid {} produces 400 only after body ends.
        body=socket.create_connection(server.server_address,timeout=2);sockets.append(body)
        headers=f'POST /mcp HTTP/1.1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: 8\r\n\r\n'.encode().decode('unicode_escape').encode()
        body.sendall(headers);start=time.monotonic()
        for byte in b'{      }':
            body.sendall(bytes([byte]));time.sleep(.07)
        response=body.recv(4096)
        body_elapsed=time.monotonic()-start
        body_accepted=response.startswith(b'HTTP/1.1 400')
        baseline=threading.active_count()
        idle=[]
        for _ in range(12):
            sock=socket.create_connection(server.server_address,timeout=2)
            idle.append(sock);sockets.append(sock)
        time.sleep(.05)
        growth=threading.active_count()-baseline
        time.sleep(.35)
        closed=sum(sock.recv(1)==b'' for sock in idle)
        result={'timeout_seconds':.2,'drip_interval_seconds':.07,
                'slow_header_elapsed_seconds':header_elapsed,'slow_header_reached_auth_response':header_accepted,
                'slow_body_elapsed_seconds':body_elapsed,'slow_body_reached_json_validation':body_accepted,
                'idle_sockets':12,'additional_threads_observed':growth,'idle_sockets_closed_after_timeout':closed,
                'logical_max_sessions':1,'backend_instances':len(FakeBackend.created),
                'scope':'direct loopback gateway; setup timeout shortened for bounded probe; does not assess Nginx Internet-facing limits'}
        assert header_accepted and body_accepted
        assert header_elapsed>.4 and body_elapsed>.4 and closed==12
    finally:
        for sock in sockets:sock.close()
        server.shutdown();server.server_close();thread.join(timeout=2);handler.close_sessions()
    result['server_thread_stopped']=not thread.is_alive()
    print(json.dumps(result))
'''
with tempfile.TemporaryDirectory(prefix='traceguard-front-resource-') as directory:
    root=Path(directory)
    for name in ['traceguard','tests','policies']:
        shutil.copytree(REPO/name,root/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    # Apply only gateway portion; this probe deliberately bypasses Nginx.
    patch=(Path(__file__).with_name('front-only.patch')).read_text()
    section='--- a/'+next(p for p in patch.split('--- a/')[1:] if p.startswith('traceguard/gateway_http.py\n'))
    applied=subprocess.run(['patch','-p1'],input=section,cwd=root,capture_output=True,text=True)
    assert applied.returncode==0,applied.stderr
    result=subprocess.run(['/tmp/traceguard-regression-venv/bin/python','-c',code],cwd=root,
        env={**os.environ,'PYTHONPATH':str(root)},capture_output=True,text=True,timeout=20)
    if result.returncode:
        print(result.stderr);raise SystemExit(result.returncode)
    report=json.loads(result.stdout)
    (REPO/'reports/p95-front-resource-bounds-20260920.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report))
