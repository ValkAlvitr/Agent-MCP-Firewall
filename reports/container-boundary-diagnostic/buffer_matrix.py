"""Disposable HAProxy/Nginx response-backpressure memory probe."""
import argparse, concurrent.futures, importlib.util, json, os, socket, ssl, subprocess, tempfile, time
from pathlib import Path
import yaml
REPO=Path(__file__).resolve().parents[2]
HAPROXY='haproxy@sha256:e0d1dc5a92d389551a968627602fcd64b038af819b496c9636bbc38a3cf745b4'
PYTHON='python@sha256:da047cb8f9d1d98e5c070f5300ba9f7274e33b8fc0e5be5ed88740aed1b95ba9'
def run(a,**kw): return subprocess.run(a,check=True,capture_output=True,text=True,timeout=240,**kw).stdout.strip()
def main():
 parser=argparse.ArgumentParser(); parser.add_argument('--combined',action='store_true'); parser.add_argument('--uploads-only',action='store_true'); parser.add_argument('--memory',default='512m'); parser.add_argument('--bufsize',type=int,default=2097152); args=parser.parse_args()
 mode='combined 64 uploads + 64 responses' if args.combined else ('uploads-only 128 incomplete uploads' if args.uploads_only else 'response-only 100 slow responses')
 report={'scope':mode+f'; {args.memory} HAProxy cgroup v1 limit; tune.bufsize={args.bufsize}', 'bufsize_bytes':args.bufsize,'production_limit_qualified':False}
 with tempfile.TemporaryDirectory(prefix='tg-response-pressure-') as d:
  root=Path(d); project='tg-response-'+root.name.rsplit('-',1)[-1]
  spec=importlib.util.spec_from_file_location('render',REPO/'deploy/upload-guard/render.py'); m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); model=m.render(root); (root/'haproxy.cfg').write_text((root/'haproxy.cfg').read_text().replace('tune.bufsize 2097152', f'tune.bufsize {args.bufsize}'))
  run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(root/'privkey.pem'),'-out',str(root/'fullchain.pem'),'-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'])
  (root/'bundle.pem').write_bytes((root/'fullchain.pem').read_bytes()+(root/'privkey.pem').read_bytes()); (root/'bundle.pem').chmod(0o600)
  run(['docker','run','--rm','--network','none','--user','0:0','-v',f'{root}:/fixture','--entrypoint','sh',HAPROXY,'-c','chown 99 /fixture/bundle.pem'])
  (root/'backend.py').write_text('''import threading\nfrom http.server import BaseHTTPRequestHandler,ThreadingHTTPServer\nBODY=b"z"*(4*1024*1024)\nclass H(BaseHTTPRequestHandler):\n def do_POST(self):\n  n=int(self.headers.get("Content-Length","0")); self.rfile.read(n); self.send_response(200); self.send_header("Content-Length",str(len(BODY))); self.send_header("X-Seen-IP",self.headers.get("X-Real-IP","")); self.end_headers(); self.wfile.write(BODY)\n def do_GET(self): self.send_response(200); self.send_header("Content-Length","2"); self.end_headers(); self.wfile.write(b"ok")\n def log_message(self,*a): pass\nfor p in (8080,8765): threading.Thread(target=ThreadingHTTPServer(("0.0.0.0",p),H).serve_forever,daemon=True).start()\nthreading.Event().wait()\n''')
  services=model['services']; proxy=services['reverse-proxy']; proxy['image']='nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10'; proxy['depends_on']=['fixture-backend']; proxy['volumes']=[f'{root}/nginx.conf:/etc/nginx/nginx.conf:ro',f'{root}/fullchain.pem:/etc/nginx/tls/fullchain.pem:ro',f'{root}/privkey.pem:/etc/nginx/tls/privkey.pem:ro']
  guard=services['upload-guard']; guard.update(image=HAPROXY,mem_limit=args.memory,ports=['127.0.0.1::8443'],environment={'TRACEGUARD_UPLOAD_UPSTREAM_NAME':'localhost'}); guard['volumes'][1]['source']=str(root/'bundle.pem'); guard['volumes'][2]['source']=str(root/'fullchain.pem')
  fixture={'image':PYTHON,'command':['python','/fixture/backend.py'],'volumes':[f'{root}/backend.py:/fixture/backend.py:ro'],'networks':{'edge':{},'private':{'aliases':['traceguard-control-plane']+[f'traceguard-gateway-{i}' for i in (1,2,3)]}},'read_only':True,'environment':{'PYTHONDONTWRITEBYTECODE':'1'}}
  path=root/'compose.yaml'; path.write_text(yaml.safe_dump({'services':{'reverse-proxy':proxy,'upload-guard':guard,'fixture-backend':fixture},'networks':model['networks']},sort_keys=False)); cmd=['docker','compose','-p',project,'-f',str(path)]
  def compose(*a): return run(cmd+list(a))
  def memory():
   lines=compose('exec','-T','upload-guard','sh','-c','for f in memory.limit_in_bytes memory.usage_in_bytes memory.max_usage_in_bytes memory.failcnt; do cat /sys/fs/cgroup/memory/$f; done; cat /sys/fs/cgroup/memory/memory.oom_control').splitlines()
   return dict(zip(['limit_bytes','usage_bytes','peak_bytes','failcnt'],map(int,lines[:4])))|{'oom_control':lines[4:]}
  conns=[]
  try:
   compose('up','-d'); port=int(compose('port','upload-guard','8443').rsplit(':',1)[1]); ctx=ssl.create_default_context(cafile=str(root/'fullchain.pem'))
   for _ in range(50):
    try:
     s=ctx.wrap_socket(socket.create_connection(('127.0.0.1',port),timeout=10),server_hostname='localhost'); s.close(); break
    except OSError: time.sleep(.1)
   report['memory_before']=memory()
   guard_id=compose('ps','-q','upload-guard'); inspected=json.loads(run(['docker','inspect',guard_id]))[0]
   target=inspected['NetworkSettings']['Networks'][project+'_edge']['IPAddress']
   sources=[json.loads(run(['docker','network','inspect',project+'_'+n]))[0]['IPAM']['Config'][0]['Gateway'] for n in ('edge','private')]
   def open_slow(_,source=None):
    raw=socket.socket(); raw.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096); raw.settimeout(15); raw.connect(('127.0.0.1',port)); c=ctx.wrap_socket(raw,server_hostname='localhost'); c.sendall(b'POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}'); c.recv(512); return c
   if args.combined or args.uploads_only:
    upload_count=64 if args.combined else 128
    def open_direct(i):
     try:
      raw=socket.socket(); raw.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096); raw.settimeout(15); raw.bind((sources[0],0)); raw.connect((target,8443)); c=ctx.wrap_socket(raw,server_hostname='localhost'); c.sendall(b'POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}'); c.recv(512); return c
     except (OSError, ssl.SSLError): return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=upload_count) as pool:
     opened=[]; rejected=0
     for future in pool.map(open_direct,range(upload_count)):
      if future is None: rejected += 1
      else: opened.append(future)
     conns=opened
    def incomplete(i):
     raw=socket.socket(); raw.settimeout(15); raw.bind((sources[1],0)); raw.connect((target,8443)); c=ctx.wrap_socket(raw,server_hostname='localhost'); c.sendall(b'POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n'+b'x'*1048575); response=c.recv(4096); c.close(); return response.split(b'\r\n')[0].decode()
    if args.combined:
     upload_pool=concurrent.futures.ThreadPoolExecutor(max_workers=64); uploads=[upload_pool.submit(incomplete,i) for i in range(64)]
   elif not args.uploads_only:
    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as pool: conns=list(pool.map(open_slow,range(100)))
   time.sleep(3); report['open_clients']=len(conns); report['connection_rejections']=locals().get('rejected',0); report['memory_during']=memory()
   for c in conns: c.close()
   conns=[]
   if args.combined:
    statuses=[f.result() for f in uploads]; upload_pool.shutdown(); report['upload_status_counts']={s:statuses.count(s) for s in sorted(set(statuses))}; assert all(('408' in s or '400' in s) for s in statuses)
   time.sleep(2); report['memory_after']=memory()
   state=json.loads(run(['docker','inspect',compose('ps','-q','upload-guard')]))[0]['State']; report['restart_count']=json.loads(run(['docker','inspect',compose('ps','-q','upload-guard')]))[0]['RestartCount']; report['state']={k:state[k] for k in ('Status','OOMKilled','ExitCode')}
   report['proxy_logs']=compose('logs','--no-log-prefix','upload-guard')[-12000:]
   report['lifecycle_events']=[]
   if report['restart_count']:
    raw_events=subprocess.run(['docker','events','--since','10m','--until','0s','--filter','container='+guard_id,'--format','{{json .}}'],capture_output=True,text=True,timeout=20).stdout
    report['lifecycle_events']=[json.loads(line) for line in raw_events.splitlines() if line]
   assert report['memory_after']['failcnt']==0 and 'oom_kill 0' in report['memory_after']['oom_control'] and report['restart_count']==0
   report['passed']=True
  except Exception as e: report.update(passed=False,error_type=type(e).__name__); raise
  finally:
   for c in conns:
    try:c.close()
    except OSError:pass
   compose('down','--volumes','--remove-orphans'); report['cleaned_up']=True; (REPO/(f'reports/upload-guard-buffer-matrix-{args.bufsize}-{args.memory}-20260922.json' if args.combined else f'reports/upload-guard-response-backpressure-{args.memory}-20260922.json')).write_text(json.dumps(report,indent=2)+'\n'); print(json.dumps(report,indent=2))
if __name__=='__main__':main()
