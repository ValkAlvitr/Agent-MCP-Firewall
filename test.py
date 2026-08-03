import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from traceguard.soc_connector import (
    DeliveryResponse,
    deliver_event,
)

event = {
    "event_id": "unreachable-event",
    "event_type": "security_decision",
    "decision": "block",
    "trace_id": "trace-unreachable-001",
}
secret = os.environ["SOC_WEBHOOK_SECRET"]
url = "http://127.0.0.1:8091/events"

def sender(payload, signature, key):
    request = Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-TraceGuard-Signature": signature,
            "Idempotency-Key": key,
        },
    )
    try:
        with urlopen(request, timeout=2) as response:
            return DeliveryResponse(response.status, response.read().decode())
    except HTTPError as error:
        return DeliveryResponse(error.code, "http_error")
    except (URLError, TimeoutError, OSError):
        return DeliveryResponse(599, "transport_error")

result = deliver_event(
    event=event,
    secret=secret,
    sender=sender,
    max_attempts=3,
    sleeper=lambda _: None,
)
print(result)