"""Test-only model egress proxy: one allowlisted HTTPS origin, nothing else.

A minimal stdlib CONNECT proxy. Only CONNECT to the configured host on the
configured port is bridged; every other target - including literal IPs,
other ports, and non-CONNECT methods - is denied and recorded. The status
endpoint exposes counters (never request contents) for acceptance evidence.
"""
from __future__ import annotations

import argparse
import json
import re
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_ALLOWED_HOST = re.compile(r"^[A-Za-z0-9.-]+$")


def load_config(path: str) -> dict:
    values = {}
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    host = values.get("allowed_host", "")
    if not _ALLOWED_HOST.fullmatch(host):
        raise ValueError("allowed_host must be a bare DNS hostname")
    if values.get("allowed_port") != "443":
        raise ValueError("allowed_port must be 443")
    if values.get("deny_all_others") != "true":
        raise ValueError("deny_all_others must be true")
    return {"allowed_host": host, "allowed_port": 443}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--listen-port", type=int, default=3128)
    args = parser.parse_args()
    config = load_config(args.config)
    state = {"allowed": 0, "denied": 0, "denied_targets": [], "connect_failures": []}
    lock = threading.Lock()

    def record_connect_failure(error: OSError) -> None:
        safe_types = {"ConnectionRefusedError", "ConnectionResetError", "TimeoutError", "gaierror"}
        error_type = type(error).__name__
        record = {
            "stage": "upstream_connect",
            "exception_type": error_type if error_type in safe_types else "OSError",
            "os_errno": error.errno if type(getattr(error, "errno", None)) is int else None,
        }
        with lock:
            state["connect_failures"].append(record)
            del state["connect_failures"][:-50]

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _deny(self, target: str) -> None:
            with lock:
                state["denied"] += 1
                if len(state["denied_targets"]) < 50:
                    state["denied_targets"].append(target[:120])
            body = b"denied by model egress policy"
            self.send_response(403)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_CONNECT(self) -> None:
            host, _, port_text = self.path.partition(":")
            if (host != config["allowed_host"]
                    or port_text != str(config["allowed_port"])
                    or not _ALLOWED_HOST.fullmatch(host)):
                self._deny(self.path)
                return
            try:
                upstream = socket.create_connection((host, config["allowed_port"]), timeout=10)
                # create_connection leaves its timeout on the socket. Do not
                # cut a live tunnel off at the 10-second connection deadline:
                # model clients own their 30-second read deadline; this is a
                # separate, bounded idle timeout for abandoned tunnels.
                upstream.settimeout(60)
            except OSError as exc:
                record_connect_failure(exc)
                self._deny(f"unreachable:{host}")
                return
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
            with lock:
                state["allowed"] += 1

            def relay(source: socket.socket, sink: socket.socket) -> None:
                try:
                    while True:
                        chunk = source.recv(65536)
                        if not chunk:
                            break
                        sink.sendall(chunk)
                except OSError:
                    pass
                finally:
                    try:
                        sink.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            client = self.connection
            threading.Thread(target=relay, args=(client, upstream), daemon=True).start()
            relay(upstream, client)

        def do_GET(self) -> None:
            if self.path == "/__proxy_status":
                with lock:
                    body = json.dumps(state).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/health":
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
                return
            self._deny(self.path)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length:
                self.rfile.read(length)
            self._deny(self.path)

        def log_message(self, *_args) -> None:
            return

    ThreadingHTTPServer(("0.0.0.0", args.listen_port), Handler).serve_forever()


if __name__ == "__main__":
    main()
