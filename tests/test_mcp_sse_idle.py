"""Small SSE frames must survive the request/header deadline and intermediary."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import http.client
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from traceguard.mcp_http_adapters import build_http_adapter

FRAME=b': synthetic heartbeat\n\n'


@contextmanager
def source(content_type='text/event-stream'):
    release=threading.Event()
    class Handler(BaseHTTPRequestHandler):
        protocol_version='HTTP/1.1'
        def do_GET(self):
            self.send_response(200)
            self.send_header('Content-Type',content_type)
            self.send_header('Transfer-Encoding','chunked')
            self.end_headers()
            self.wfile.write(format(len(FRAME),'x').encode()+b'\r\n'+FRAME+b'\r\n');self.wfile.flush()
            release.wait(3)
            try:self.wfile.write(b'0\r\n\r\n');self.wfile.flush()
            except OSError:pass
            self.close_connection=True
        def log_message(self,*args):pass
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    server.daemon_threads=True
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:yield server.server_port,release
    finally:
        release.set();server.shutdown();server.server_close();thread.join(1)


@pytest.mark.parametrize('adapter_name',['urllib','httpx'])
def test_control_get_yields_heartbeat_before_stream_closes(adapter_name):
    with source() as (port,release):
        adapter=build_http_adapter(adapter_name)
        exchange=adapter.open_control('GET',f'http://127.0.0.1:{port}/mcp',
            headers={'Accept':'text/event-stream'},body=None,timeout=1,
            cancel_event=threading.Event(),absolute_deadline=time.monotonic()+1,
            resolved_address=('127.0.0.1',port))
        rows=[];ready=threading.Event()
        def read():
            try:rows.append(next(exchange.iter_bytes()))
            except Exception as error:rows.append(type(error).__name__)
            finally:ready.set()
        thread=threading.Thread(target=read);thread.start()
        try:
            assert ready.wait(.3),'SSE heartbeat buffered until stream EOF or socket timeout'
            assert rows==[FRAME]
            assert not release.is_set()
        finally:
            exchange.close();adapter.close();release.set();thread.join(1)
        assert not thread.is_alive()


@pytest.mark.parametrize('adapter_name',['urllib','httpx'])
@pytest.mark.parametrize('content_type',['text/event-stream','application/json'])
def test_only_successful_sse_get_has_separate_read_idle_timeout(adapter_name,content_type):
    with source(content_type) as (port,release):
        adapter=build_http_adapter(adapter_name)
        exchange=adapter.open_control('GET',f'http://127.0.0.1:{port}/mcp',
            headers={'Accept':'text/event-stream'},body=None,timeout=.2,
            cancel_event=threading.Event(),absolute_deadline=time.monotonic()+.2,
            resolved_address=('127.0.0.1',port))
        try:
            timeout=exchange._connection.sock.gettimeout()
            if content_type=='text/event-stream':assert timeout>=60
            else:assert 0<timeout<=.2
        finally:exchange.close();adapter.close();release.set()


def test_observer_forwards_small_sse_frame_without_waiting_for_eof():
    with source() as (upstream,release):
        with socket.socket() as reserved:
            reserved.bind(('127.0.0.1',0));port=reserved.getsockname()[1]
        script=Path(__file__).resolve().parents[1]/'demo/trusted_agent_host/observer.py'
        process=subprocess.Popen([sys.executable,str(script),'--listen-port',str(port),
            '--upstream',f'http://127.0.0.1:{upstream}/mcp'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        connection=None;thread=None;ready=threading.Event();rows=[]
        try:
            deadline=time.monotonic()+3
            while True:
                health=http.client.HTTPConnection('127.0.0.1',port,timeout=.2)
                try:
                    health.request('GET','/health');assert health.getresponse().read()==b'ok';break
                except OSError:
                    if time.monotonic()>=deadline:raise
                    time.sleep(.01)
                finally:health.close()
            connection=http.client.HTTPConnection('127.0.0.1',port,timeout=1)
            connection.request('GET','/mcp',headers={'Accept':'text/event-stream'})
            response=connection.getresponse()
            assert response.status==200
            def read():
                try:rows.append(response.read1(65536))
                except Exception as error:rows.append(type(error).__name__)
                finally:ready.set()
            thread=threading.Thread(target=read);thread.start()
            assert ready.wait(.3),'observer buffered SSE heartbeat'
            assert rows==[FRAME] and not release.is_set()
        finally:
            release.set()
            if connection:connection.close()
            process.terminate();process.wait(3)
            if thread:thread.join(2)
        assert thread is None or not thread.is_alive()


def idle_proof_fixture():
    rows=[{'idle_seconds':delay,'client_tool_requests':2,
           'statuses':['completed','completed'],'content_verified':True,
           'client_transport':{'retry_count':0,'recovery_count':0,'close_completed':True}}
          for delay in (0,12,35,65)]
    diagnostics={'capture_errors':[],'gateway_logs':{'events':[],'discarded_lines':0},
        'containers':[{'service':service,'status':'running','running':True,
                       'oom_killed':False,'restart_count':0,'exit_code':0}
                      for service in ('backend','gateway','observer','tls')]}
    return {'rows':rows},diagnostics


def test_idle_matrix_proof_requires_all_four_pauses_and_exact_dispatches():
    from scripts.check_p1_3_sse_idle import verify_idle_proof
    result,diagnostics=idle_proof_fixture()
    assert verify_idle_proof(result,diagnostics,backend_delta=8,proxy_tunnels=0)['status']=='PASS'
    for delta,tunnels in [(7,0),(9,0),(8,1),(True,0)]:
        with pytest.raises(ValueError,match='sse_idle_proof'):
            verify_idle_proof(result,diagnostics,backend_delta=delta,proxy_tunnels=tunnels)
    for rows in ([],result['rows'][:-1],result['rows']+[result['rows'][0]]):
        with pytest.raises(ValueError,match='sse_idle_proof'):
            verify_idle_proof({'rows':rows},diagnostics,backend_delta=8,proxy_tunnels=0)


@pytest.mark.parametrize('change',[
    {'statuses':['completed','unavailable']},{'idle_seconds':64},
    {'client_tool_requests':3},{'content_verified':False},
    {'client_transport':{'retry_count':1,'recovery_count':0,'close_completed':True}},
    {'client_transport':{'retry_count':0,'recovery_count':0,'close_completed':False}},
    {'error':{}},{'exception_type':'TimeoutError'},
])
def test_idle_matrix_rejects_incomplete_or_retried_reads(change):
    from scripts.check_p1_3_sse_idle import verify_idle_proof
    result,diagnostics=idle_proof_fixture();result['rows'][0].update(change)
    with pytest.raises(ValueError,match='sse_idle_proof'):
        verify_idle_proof(result,diagnostics,backend_delta=8,proxy_tunnels=0)


@pytest.mark.parametrize('change',[
    {'capture_errors':['unavailable']},{'gateway_logs':{'events':[{}],'discarded_lines':0}},
    {'gateway_logs':{'events':[],'discarded_lines':1}},{'containers':[]},
])
def test_idle_matrix_rejects_missing_or_failure_diagnostics(change):
    from scripts.check_p1_3_sse_idle import verify_idle_proof
    result,diagnostics=idle_proof_fixture();diagnostics.update(change)
    with pytest.raises(ValueError,match='sse_idle_proof'):
        verify_idle_proof(result,diagnostics,backend_delta=8,proxy_tunnels=0)


def test_idle_suite_is_required_in_ci():
    assert 'tests/test_mcp_sse_idle.py' in (Path(__file__).resolve().parents[1]/'scripts/product_ci.sh').read_text()


@pytest.mark.parametrize('adapter_name',['urllib','httpx'])
def test_close_interrupts_established_sse_idle_read(adapter_name):
    with source() as (port,release):
        adapter=build_http_adapter(adapter_name)
        exchange=adapter.open_control('GET',f'http://127.0.0.1:{port}/mcp',
            headers={'Accept':'text/event-stream'},body=None,timeout=.2,
            cancel_event=threading.Event(),absolute_deadline=time.monotonic()+.2,
            resolved_address=('127.0.0.1',port))
        iterator=exchange.iter_bytes()
        assert next(iterator)==FRAME
        entered=threading.Event();done=threading.Event()
        def read():
            entered.set()
            try:next(iterator,None)
            finally:done.set()
        thread=threading.Thread(target=read);thread.start()
        assert entered.wait(1)
        try:
            exchange.close()
            assert done.wait(.5),'close waited for the long SSE idle timeout'
        finally:
            release.set();adapter.close();thread.join(1)
        assert not thread.is_alive()


@pytest.mark.parametrize('diagnostic_error,cleanup_error',[(False,False),(True,False),(False,True)])
def test_idle_probe_seals_failures_after_snapshot_and_cleanup(
        tmp_path,monkeypatch,diagnostic_error,cleanup_error):
    import json
    from types import SimpleNamespace
    import scripts.check_p1_3_sse_idle as module
    binding={'run_profile':{},'source_revision':'rev','source_tree':'tree','tag':'tag','image_id':'image'}
    path=tmp_path/'binding.json';path.write_text(json.dumps(binding))
    output=tmp_path/'failed.json';events=[]
    diagnostics={'capture_errors':[],'gateway_logs':{'events':[]},'containers':[]}
    class Runtime:
        temp=tmp_path/'already-removed'
        def __init__(self,*a,**k):pass
        def start(self):pass
        def reset_workspace(self,*a):pass
        def write_clients(self,*a):pass
        def observer_count(self):return 0
        def dc(self,*a,**k):return SimpleNamespace(stdout='{"rows":[],"allowed":0}')
        def snapshot_diagnostics(self):
            events.append('diagnostics')
            if diagnostic_error:raise OSError('PRIVATE_PROSE')
            return diagnostics
        def close(self):
            events.append('close')
            if cleanup_error:raise OSError('PRIVATE_PROSE')
    def command(args):
        if args[0]=='git':return 'tree' if args[-1]=='HEAD^{tree}' else 'rev'
        return json.dumps([{'Id':'image','Config':{'Labels':{'org.opencontainers.image.revision':'rev'}}}])
    monkeypatch.setattr(module,'Runtime',Runtime)
    monkeypatch.setattr(module,'command',command)
    monkeypatch.setattr(module,'resources',lambda:{'containers':[]})
    monkeypatch.setattr(module,'READ_ERRORS_PROFILE',SimpleNamespace(verify_normative=lambda **k:{}))
    monkeypatch.setattr(module,'resolve_backend_target',lambda *a:{})
    monkeypatch.setattr(module,'verify_backend_image',lambda *a:None)
    monkeypatch.setattr(module,'verify_runtime_isolation',lambda *a:{'verified':True})
    assert module.main(['--binding',str(path),'--out',str(output)])==2
    record=json.loads(output.read_text())
    assert record['status']=='FAIL' and record['failure_codes']==['idle_proof_ValueError']
    assert record['cleanup_ok'] is (not cleanup_error)
    assert events==['diagnostics','close']
    assert 'PRIVATE_' not in output.read_text()
    assert record['runtime_diagnostics']==({'capture_errors':['runtime_diagnostics_OSError']}
                                           if diagnostic_error else diagnostics)
