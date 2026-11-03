"""Real loopback TCP tests; no provider requests, credentials or case data."""
import http.client
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

import pytest


@pytest.fixture
def local_proxy(tmp_path):
    origin = socket.create_server(('127.0.0.1', 0))
    origin.settimeout(.1)
    stop = threading.Event()
    state = {'delay': .25, 'connections': 0}

    def respond(connection):
        with connection:
            connection.settimeout(2)
            try:
                if connection.recv(4) == b'ping':
                    if not stop.wait(state['delay']):
                        connection.sendall(b'pong')
            except OSError:
                pass

    def serve():
        while not stop.is_set():
            try:
                connection, _ = origin.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            state['connections'] += 1
            threading.Thread(target=respond, args=(connection,), daemon=True).start()

    server_thread = threading.Thread(target=serve, daemon=True)
    server_thread.start()
    with socket.socket() as allocation:
        allocation.bind(('127.0.0.1', 0))
        proxy_port = allocation.getsockname()[1]
    config = tmp_path / 'model-egress.conf'
    config.write_text('allowed_host=fixture.internal\nallowed_port=443\ndeny_all_others=true\n')
    # Scale connection and tunnel timeouts equally, preserving their relation.
    # Redirect only the exact allowlisted destination to our loopback fixture.
    bootstrap = '''import importlib.util,socket,sys
spec=importlib.util.spec_from_file_location('proxy',sys.argv[1])
module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
original_connect=socket.create_connection
origin_port=int(sys.argv[4])
class ScaledSocket:
    def __init__(self,sock): self.sock=sock
    def __getattr__(self,name): return getattr(self.sock,name)
    def settimeout(self,value): self.sock.settimeout(None if value is None else value/100)
def fixture_connect(address,timeout=socket._GLOBAL_DEFAULT_TIMEOUT,*args,**kwargs):
    assert address == ('fixture.internal',443), 'destination escaped fixture'
    return ScaledSocket(original_connect(('127.0.0.1',origin_port),timeout/100,*args,**kwargs))
socket.create_connection=fixture_connect
original_server=module.ThreadingHTTPServer
module.ThreadingHTTPServer=lambda address,handler: original_server(('127.0.0.1',address[1]),handler)
sys.argv=['proxy','--config',sys.argv[2],'--listen-port',sys.argv[3]]
module.main()
'''
    proxy_source = Path(__file__).resolve().parents[1] / 'demo/trusted_agent_host/model_egress_proxy.py'
    process = subprocess.Popen([
        sys.executable, '-c', bootstrap, str(proxy_source), str(config),
        str(proxy_port), str(origin.getsockname()[1]),
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 5
        while True:
            try:
                with socket.create_connection(('127.0.0.1', proxy_port), timeout=.1):
                    break
            except OSError:
                if time.monotonic() >= deadline or process.poll() is not None:
                    raise AssertionError('local fixture proxy failed to start')
                time.sleep(.01)
        yield proxy_port, state
    finally:
        process.terminate()
        process.wait(timeout=5)
        stop.set()
        origin.close()
        server_thread.join(timeout=2)
        assert not server_thread.is_alive()


def connect(proxy_port, target):
    client = socket.create_connection(('127.0.0.1', proxy_port), timeout=2)
    client.sendall(f'CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n'.encode())
    header = b''
    while not header.endswith(b'\r\n\r\n'):
        chunk = client.recv(1)
        assert chunk, 'proxy closed before CONNECT response'
        header += chunk
    return client, header


def test_delayed_response_survives_connection_timeout(local_proxy):
    port, _ = local_proxy
    client, header = connect(port, 'fixture.internal:443')
    with client:
        assert b' 200 ' in header
        client.sendall(b'ping')
        assert client.recv(4) == b'pong'


def test_tunnel_idle_timeout_remains_bounded(local_proxy):
    port, state = local_proxy
    state['delay'] = 3
    client, header = connect(port, 'fixture.internal:443')
    with client:
        assert b' 200 ' in header
        client.sendall(b'ping')
        assert client.recv(4) == b''


@pytest.mark.parametrize('target', [
    'example.invalid:443', '127.0.0.1:443', 'fixture.internal:80',
])
def test_denied_target_never_reaches_origin(local_proxy, target):
    port, state = local_proxy
    client, header = connect(port, target)
    with client:
        assert b' 403 ' in header
    assert state['connections'] == 0
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
    try:
        connection.request('GET', '/__proxy_status')
        response = connection.getresponse()
        counters = json.loads(response.read())
        assert counters['allowed'] == 0
        assert counters['denied'] == 1
    finally:
        connection.close()
