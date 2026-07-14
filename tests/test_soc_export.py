import json
import tempfile
import unittest
from pathlib import Path

from traceguard.runtime import TraceGuardRuntime
from traceguard.scenarios import get_scenario
from traceguard.soc_export import build_soc_events, export_soc_events
from traceguard.tracing import TraceRecorder


class SocExportTests(unittest.TestCase):
    def test_exports_blocking_events_to_jsonl(self) -> None:
        scenario = get_scenario("cve_style_webpage_ssh_exfiltration", "scenarios/fixtures")
        recorder = TraceRecorder()
        runtime = TraceGuardRuntime(recorder=recorder, policy_path="policies/default.yaml")
        runtime.evaluate_sequence(scenario.user_request, scenario.sources, scenario.tool_calls)

        trace = recorder.to_dict()
        events = build_soc_events(trace)
        self.assertGreater(len(events), 0)

        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "soc.jsonl"
            result = export_soc_events(trace, path)

            self.assertTrue(path.exists())
            self.assertEqual(result["event_count"], len(events))
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), len(events))
            first = json.loads(lines[0])
            self.assertIn("trace_id", first)
            self.assertIn(first["event_type"], {"detection", "policy_match", "decision", "active_taint", "taint_update"})


if __name__ == "__main__":
    unittest.main()
