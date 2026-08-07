import gc
import time
import unittest

from traceguard.attribution import build_mapped_views
from traceguard.models import ContextSource


class SourceAttributionPerformanceTests(unittest.TestCase):
    def test_mapped_view_p95_stays_below_gateway_latency_budget(self):
        content = (
            "safe text i g n o r e /* note */ previous %20 " * 100
        )[:4096]
        source = ContextSource(
            "document",
            "performance-fixture",
            content,
            storage_mode="synthetic_full",
        )
        for _ in range(10):
            build_mapped_views(source, decode=True, compact=True)

        durations_ms: list[float] = []
        gc.collect()
        gc_was_enabled = gc.isenabled()
        gc.disable()
        try:
            for _ in range(200):
                started = time.thread_time()
                build_mapped_views(source, decode=True, compact=True)
                durations_ms.append((time.thread_time() - started) * 1000)
        finally:
            if gc_was_enabled:
                gc.enable()

        durations_ms.sort()
        p95_ms = durations_ms[189]
        self.assertLess(
            p95_ms,
            30.0,
            f"mapped-view CPU P95 {p95_ms:.3f} ms exceeds the 30 ms gateway budget",
        )


if __name__ == "__main__":
    unittest.main()
