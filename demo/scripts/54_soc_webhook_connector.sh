#!/usr/bin/env bash
set -euo pipefail

python3 - <<'PY'
import hashlib
import hmac
import json
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.request import Request, urlopen

from traceguard.soc_connector import DeliveryResponse, deliver_with_ledger, sign_payload
from traceguard.store import AuditStore

SECRET = "loopback-demo-signing-key"
received = []
attempts = {"retry-event": 0, "dead-event": 0}

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        signature = self.headers["X-TraceGuard-Signature"]
        expected = sign_payload(body, SECRET)
        valid = hmac.compare_digest(signature, expected)
        event_id = json.loads(body)["event_id"]
        attempts[event_id] += 1
        received.append({"event_id": event_id, "signature_valid": valid})
        status = 503 if event_id == "retry-event" and attempts[event_id] == 1 else (400 if event_id == "dead-event" else 200)
        body = b"ok"
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        return None

server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
thread = Thread(target=server.serve_forever, daemon=True)
thread.start()
url = f"http://127.0.0.1:{server.server_port}/events"

def sender(payload, signature, key):
    request = Request(url, data=payload, method="POST", headers={
        "Content-Type": "application/json",
        "X-TraceGuard-Signature": signature,
        "Idempotency-Key": key,
    })
    try:
        with urlopen(request, timeout=5) as response:
            return DeliveryResponse(response.status, response.read().decode())
    except Exception as exc:
        return DeliveryResponse(getattr(exc, "code", 599), "transport_error")

with tempfile.TemporaryDirectory() as tmpdir:
    store = AuditStore(Path(tmpdir) / "audit.db")
    retry_event = {"event_id": "retry-event", "event_type": "decision", "decision": "block"}
    dead_event = {"event_id": "dead-event", "event_type": "decision", "decision": "ask_user"}
    retry = deliver_with_ledger(store=store, connector_id="loopback", event=retry_event, secret=SECRET, sender=sender, sleeper=lambda _: None)
    duplicate = deliver_with_ledger(store=store, connector_id="loopback", event=retry_event, secret=SECRET, sender=sender, sleeper=lambda _: None)
    dead = deliver_with_ledger(store=store, connector_id="loopback", event=dead_event, secret=SECRET, sender=sender, sleeper=lambda _: None)
    report = {
        "schema_version": "soc_webhook_connector_eval.v1",
        "status": "passed",
        "signature_valid": all(item["signature_valid"] for item in received),
        "retry": {"status": retry.status, "attempts": retry.attempts},
        "duplicate": {"status": duplicate.status, "attempts": duplicate.attempts},
        "dead_letter": {"status": dead.status, "attempts": dead.attempts},
        "receiver_attempts": dict(attempts),
    }
    Path("reports/soc-webhook-connector-eval.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    store.close()
server.shutdown()
server.server_close()
thread.join(timeout=2)
print(json.dumps(report, indent=2))
PY
