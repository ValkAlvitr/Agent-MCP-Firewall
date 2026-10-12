"""Raw HTTP boundary tests for the temporary ingress-only candidate."""
import http.client
import json
import socket
import unittest
import time
from traceguard.gateway_http import GatewayHTTPServer
from unittest.mock import patch
from tests import test_gateway_http as fixtures


class FrontKeepaliveTests(unittest.TestCase):
    stop_server = fixtures.GatewayHTTPTests.stop_server
    write_credentials = fixtures.GatewayHTTPTests.write_credentials
    request = fixtures.GatewayHTTPTests.request
    initialize = fixtures.GatewayHTTPTests.initialize

    def setUp(self):
        original = fixtures.build_gateway_handler
        def short_timeout(**kwargs):
            return original(**kwargs, timeout=.3)
        with patch.object(fixtures, 'build_gateway_handler', side_effect=short_timeout), patch.object(fixtures, 'ThreadingHTTPServer', side_effect=lambda address, handler: GatewayHTTPServer(address, handler, max_connections=1)):
            fixtures.GatewayHTTPTests.setUp(self)

    def connect(self):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=3)
        self.addCleanup(connection.close)
        return connection

    def rpc(self, connection, method='initialize', sid=None, token=None, headers=None):
        h = {'Content-Type':'application/json', 'Authorization':'Bearer '+(token or self.token)}
        if sid: h['Mcp-Session-Id'] = sid
        h.update(headers or {})
        connection.request('POST','/mcp',json.dumps({'jsonrpc':'2.0','id':1,'method':method,'params':{}}),h)
        response = connection.getresponse()
        data = response.read()
        return response.status, dict(response.headers), json.loads(data) if data else {}

    def packet(self, *, body=None, sid=None, method='POST', path='/mcp', headers=None, version='HTTP/1.1'):
        if body is None:
            body = json.dumps({'jsonrpc':'2.0','id':7,'method':'tools/list','params':{}}).encode()
        h=[('Authorization','Bearer '+self.token),('Content-Type','application/json'),('Content-Length',str(len(body)))]
        if sid: h.append(('Mcp-Session-Id',sid))
        if headers is not None: h=headers
        return (f'{method} {path} {version}\r\n'+''.join(f'{k}: {v}\r\n' for k,v in h)+'\r\n').encode()+body

    def raw(self):
        sock=socket.create_connection(self.server.server_address,timeout=3)
        self.addCleanup(sock.close)
        return sock

    def read_response(self, stream):
        status=int(stream.readline().split()[1]);headers={}
        while True:
            line=stream.readline()
            if line==b'\r\n':break
            self.assertTrue(line)
            key,value=line.decode().split(':',1);headers[key.lower()]=value.strip()
        body=stream.read(int(headers.get('content-length',0)))
        return status,headers,body

    def assert_closed_response(self, sock, status):
        stream=sock.makefile('rb');self.addCleanup(stream.close)
        code,headers,_=self.read_response(stream)
        self.assertEqual(code,status)
        self.assertEqual(headers.get('connection'),'close')
        try: remaining=stream.read(1)
        except ConnectionResetError: remaining=b''
        self.assertEqual(remaining,b'')

    def test_successful_requests_reuse_same_socket(self):
        c=self.connect();status,h,_=self.rpc(c);self.assertEqual(status,200)
        first=c.sock;sid=h['Mcp-Session-Id']
        for _ in range(3):
            self.assertEqual(self.rpc(c,'tools/list',sid)[0],200)
            self.assertIs(c.sock,first)
        self.assertEqual(len(fixtures.FakeBackend.created),1)

    def test_identity_binding_is_checked_on_every_reused_request(self):
        c=self.connect();_,h,_=self.rpc(c);sid=h['Mcp-Session-Id'];first=c.sock
        self.assertEqual(self.rpc(c,token=self.other_token)[0],200)
        self.assertIs(c.sock,first)
        before=sum(len(b.calls) for b in fixtures.FakeBackend.created)
        self.assertEqual(self.rpc(c,'tools/list',sid,token=self.other_token)[0],404)
        self.assertIsNone(c.sock)
        self.assertEqual(sum(len(b.calls) for b in fixtures.FakeBackend.created),before)

    def test_revocation_closes_reused_connection_before_backend(self):
        c=self.connect();_,h,_=self.rpc(c);sid=h['Mcp-Session-Id']
        before=len(fixtures.FakeBackend.created[0].calls)
        self.rows=self.rows[1:];self.write_credentials()
        self.assertEqual(self.rpc(c,'tools/list',sid)[0],401)
        self.assertIsNone(c.sock)
        self.assertEqual(len(fixtures.FakeBackend.created[0].calls),before)

    def test_changed_task_invalidates_session_on_reused_connection(self):
        c=self.connect();_,h,_=self.rpc(c);sid=h['Mcp-Session-Id']
        self.rows[0]['user_request']='Read documentation only';self.write_credentials()
        before=len(fixtures.FakeBackend.created[0].calls)
        self.assertEqual(self.rpc(c,'tools/list',sid)[0],404)
        self.assertIsNone(c.sock)
        self.assertEqual(len(fixtures.FakeBackend.created[0].calls),before)

    def test_valid_pipeline_preserves_response_boundaries(self):
        sid=self.initialize();sock=self.raw()
        before=len(fixtures.FakeBackend.created[0].calls)
        sock.sendall(self.packet(sid=sid)+self.packet(sid=sid))
        stream=sock.makefile('rb');self.addCleanup(stream.close)
        for _ in range(2):
            status,h,body=self.read_response(stream)
            self.assertEqual(status,200);self.assertEqual(h['connection'],'keep-alive')
            self.assertIn('result',json.loads(body))
        self.assertEqual(len(fixtures.FakeBackend.created[0].calls),before+2)

    def test_rejected_or_unread_body_never_becomes_next_request(self):
        sid=self.initialize();auth=('Authorization','Bearer '+self.token)
        common=[auth,('Content-Type','application/json')]
        cases=[
            (400,self.packet(body=b'{',sid=sid)),
            (400,self.packet(body=b'{}',headers=common+[('Content-Length','2'),('Content-Length','2')])),
            (400,self.packet(body=b'0\r\n\r\n',headers=common+[('Transfer-Encoding','chunked')])),
            (400,self.packet(body=b'{}',headers=common+[('Content-Length','2'),('Transfer-Encoding','chunked')])),
            (400,self.packet(body=b'',headers=common+[('Content-Length','1048577')])),
            (400,self.packet(body=b'',headers=common+[('Content-Length','-1')])),
            (415,self.packet(body=b'ignored',headers=[auth,('Content-Type','text/plain'),('Content-Length','7')])),
            (401,self.packet(body=b'ignored',headers=[('Authorization','Bearer invalid'),('Content-Type','application/json'),('Content-Length','7')])),
            (404,self.packet(body=b'ignored',path='/not-mcp')),
        ]
        for status,packet in cases:
            with self.subTest(status=status,case=cases.index((status,packet))):
                before=len(fixtures.FakeBackend.created[0].calls)
                sock=self.raw();sock.sendall(packet+self.packet(sid=sid))
                self.assert_closed_response(sock,status)
                self.assertEqual(len(fixtures.FakeBackend.created[0].calls),before)

    def test_get_body_closes_without_running_pipelined_tool(self):
        sid=self.initialize();before=len(fixtures.FakeBackend.created[0].calls)
        sock=self.raw();sock.sendall(self.packet(body=b'ignored',method='GET',path='/health')+self.packet(sid=sid))
        self.assert_closed_response(sock,200)
        self.assertEqual(len(fixtures.FakeBackend.created[0].calls),before)

    def test_delete_body_closes_and_retires_session(self):
        sid=self.initialize();sock=self.raw()
        sock.sendall(self.packet(body=b'ignored',method='DELETE',sid=sid)+self.packet(sid=sid))
        self.assert_closed_response(sock,200)
        self.assertTrue(fixtures.FakeBackend.created[0].closed)
        self.assertEqual(self.request(sid=sid)[0],404)

    def test_explicit_close_and_http10_do_not_persist(self):
        sid=self.initialize()
        for version,extra in [('HTTP/1.0',[]),('HTTP/1.1',[('Connection','close')])]:
            with self.subTest(version=version):
                body=json.dumps({'jsonrpc':'2.0','id':1,'method':'tools/list','params':{}}).encode()
                headers=[('Authorization','Bearer '+self.token),('Content-Type','application/json'),('Content-Length',str(len(body))),('Mcp-Session-Id',sid)]+extra
                sock=self.raw();sock.sendall(self.packet(body=body,headers=headers,version=version))
                self.assert_closed_response(sock,200)

    def test_idle_socket_expires_without_revoking_logical_session(self):
        c=self.connect();_,h,_=self.rpc(c);sid=h['Mcp-Session-Id']
        c.sock.settimeout(2)
        self.assertEqual(c.sock.recv(1),b'')
        c.close()
        self.assertEqual(self.request(sid=sid)[0],200)

    def test_incomplete_body_times_out_before_backend(self):
        sock=self.raw();before=len(fixtures.FakeBackend.created)
        sock.sendall(self.packet(body=b'{',headers=[('Authorization','Bearer '+self.token),('Content-Type','application/json'),('Content-Length','100')]))
        self.assert_closed_response(sock,400)
        self.assertEqual(len(fixtures.FakeBackend.created),before)

    def test_deadline_resets_on_each_request(self):
        c = self.connect()
        _, h, _ = self.rpc(c)
        first = c.sock
        for _ in range(4):
            time.sleep(.12)
            self.assertEqual(self.rpc(c, 'tools/list', h['Mcp-Session-Id'])[0], 200)
            self.assertIs(c.sock, first)

    def test_idle_persistent_connection_holds_bounded_slot_then_releases(self):
        c = self.connect()
        _, h, _ = self.rpc(c)
        for _ in range(8):
            extra = self.raw()
            self.assertEqual(extra.recv(1), b'')
            extra.close()
        self.assertEqual(c.sock.recv(1), b'')
        self.assertTrue(self.server._connection_slots.acquire(timeout=2))
        self.server._connection_slots.release()
        self.assertEqual(self.request(sid=h['Mcp-Session-Id'])[0], 200)

    def test_dripping_second_header_expires_without_backend(self):
        c = self.connect()
        _, h, _ = self.rpc(c)
        before = len(fixtures.FakeBackend.created[0].calls)
        c.sock.sendall(b'POST /mcp HTTP/1.1\r\nX-Slow: ')
        started = time.monotonic()
        for _ in range(12):
            time.sleep(.04)
            try:
                c.sock.sendall(b' ')
            except OSError:
                break
        try:
            self.assertEqual(c.sock.recv(1), b'')
        except ConnectionResetError:
            pass
        self.assertLess(time.monotonic() - started, .8)
        self.assertEqual(len(fixtures.FakeBackend.created[0].calls), before)
