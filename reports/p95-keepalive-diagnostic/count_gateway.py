"""Diagnostic TCP accept counters only; no request contents or timing hooks."""
import json
import os
from pathlib import Path
import runpy
import signal
from traceguard.gateway_http import GatewayHTTPServer
output=Path(os.environ.pop('TRACEGUARD_ACCEPTANCE_PROFILE'))
count=0
original=GatewayHTTPServer.get_request
def accepted(self):
    global count
    result=original(self)
    count+=1
    return result
GatewayHTTPServer.get_request=accepted
def stop(*_):
    output.write_text(json.dumps({'schema_version':'gateway_accept_count.v1','tcp_connections_accepted':count}))
    raise SystemExit(0)
signal.signal(signal.SIGTERM,stop)
runpy.run_module('traceguard.cli',run_name='__main__')
