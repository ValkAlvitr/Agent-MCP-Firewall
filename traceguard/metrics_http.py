"""Private Prometheus-compatible metrics endpoint."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

from traceguard.observability import MetricRegistry


def render_prometheus(metrics: MetricRegistry) -> str:
    lines = []
    for (name, labels), value in metrics.counters.items():
        suffix = _labels(labels)
        lines.append(f"{name}_total{suffix} {value}")
    for (name, labels), value in metrics.gauges.items():
        lines.append(f"{name}{_labels(labels)} {value}")
    for (name, labels), values in metrics.histograms.items():
        for percentile in (0.5, 0.95, 0.99):
            key = "p" + str(int(percentile * 100))
            lines.append(f'{name}_quantile{{{_labels_without_braces(labels)}quantile="{percentile}"}} {metrics.snapshot()["histograms"][str((name, labels))][key]}')
        lines.append(f"{name}_count{_labels(labels)} {len(values)}")
    return "\n".join(lines) + ("\n" if lines else "")


def _labels(labels):
    return "{" + _labels_without_braces(labels) + "}" if labels else ""


def _labels_without_braces(labels):
    return ",".join(f'{key}="{str(value).replace(chr(34), chr(39))}"' for key, value in labels)


def serve_metrics(metrics: MetricRegistry, *, host: str = "127.0.0.1", port: int = 9100, stop: Callable[[], bool] | None = None) -> None:
    registry = metrics

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/metrics":
                self.send_error(404)
                return
            body = render_prometheus(registry).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer((host, port), Handler)
    try:
        while stop is None or not stop():
            server.handle_request()
    finally:
        server.server_close()
