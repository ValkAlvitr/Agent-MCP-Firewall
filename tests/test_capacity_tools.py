import http.client
import json
import socket
import unittest
from subprocess import CompletedProcess
from unittest.mock import patch

from loadtest.run_capacity import build_logical_sessions, classify_measurement, classify_transport_error, collect_worker_backlog, collect_worker_backlog_command, meets_target_rps, planned_request_count, sample_host_metrics


class CapacityToolTests(unittest.TestCase):
    def test_transport_errors_use_safe_stable_categories(self):
        self.assertEqual(classify_transport_error(socket.timeout()), "timeout")
        self.assertEqual(classify_transport_error(ConnectionResetError()), "connection_reset")
        self.assertEqual(classify_transport_error(http.client.RemoteDisconnected("details")), "remote_disconnected")
        self.assertEqual(classify_transport_error(json.JSONDecodeError("bad", "", 0)), "invalid_json_response")
        self.assertEqual(classify_transport_error(http.client.CannotSendRequest()), "http_client_state")
        self.assertEqual(classify_transport_error(RuntimeError("secret endpoint")), "other")

    def test_logical_sessions_are_stable_and_evenly_selected(self):
        sessions = build_logical_sessions(seed=20260730, count=50)

        self.assertEqual(len(sessions), 50)
        self.assertEqual(len(set(sessions)), 50)
        self.assertEqual([sessions[index % 50] for index in range(100)], sessions * 2)

    def test_dropped_calls_are_errors(self):
        result = classify_measurement(
            planned=10,
            status_errors=1,
            dropped=2,
            completed_by_deadline=8,
        )

        self.assertEqual(result["errors"], 3)
        self.assertEqual(result["error_rate"], 0.3)

    def test_host_sample_contains_operational_capacity_fields(self):
        sample = sample_host_metrics()

        self.assertIn("cpu_load_1m", sample)
        self.assertIn("memory_available_mb", sample)
        self.assertIn("disk_free_mb", sample)

    def test_planned_request_count_avoids_float_accumulation_extra_request(self):
        self.assertEqual(planned_request_count(rps=200, seconds=900), 180000)

    def test_target_rps_allows_one_scheduled_request_of_timing_jitter(self):
        self.assertTrue(meets_target_rps(completed_by_deadline=23999, rps=200, seconds=120))
        self.assertFalse(meets_target_rps(completed_by_deadline=23998, rps=200, seconds=120))

    def test_collect_worker_backlog_parses_private_worker_gauges(self):
        body = """worker_queue_depth{service=\"worker\"} 4.0
worker_jobs_pending{service=\"worker\"} 3.0
worker_jobs_running{service=\"worker\"} 1.0
worker_jobs_dead_letter{service=\"worker\"} 2.0
worker_oldest_pending_age_seconds{service=\"worker\"} 61
worker_retrying_jobs{service=\"worker\"} 1.0
"""
        with patch("loadtest.run_capacity._request_text", return_value=(200, body)):
            snapshot, status = collect_worker_backlog("http://traceguard-worker:9100/metrics")

        self.assertEqual(status, "instrumented")
        self.assertEqual(snapshot, {
            "queue_depth": 4,
            "pending": 3,
            "running": 1,
            "dead_letter": 2,
            "oldest_pending_age_seconds": 61.0,
            "retrying_count": 1,
        })

    def test_collect_worker_backlog_reports_http_failure_without_zero_snapshot(self):
        with patch("loadtest.run_capacity._request_text", return_value=(503, "")):
            snapshot, status = collect_worker_backlog("http://traceguard-worker:9100/metrics")

        self.assertIsNone(snapshot)
        self.assertEqual(status, "unavailable_http_503")

    def test_collect_worker_backlog_command_reads_aggregate_json(self):
        payload = '{"completed":3,"dead_letter":0,"oldest_pending_age_seconds":4.5,"pending":2,"queue_depth":3,"retrying_count":1,"running":1}'
        with patch("loadtest.run_capacity.subprocess.run", return_value=CompletedProcess(["snapshot"], 0, payload, "")) as run:
            snapshot, status = collect_worker_backlog_command("docker compose exec -T traceguard-worker traceguard worker-backlog-snapshot")

        self.assertEqual(status, "instrumented")
        self.assertEqual(snapshot["completed"], 3)
        self.assertFalse(run.call_args.kwargs["shell"])

    def test_collect_worker_backlog_command_reports_failure_without_snapshot(self):
        with patch("loadtest.run_capacity.subprocess.run", return_value=CompletedProcess(["snapshot"], 1, "", "database unavailable")):
            snapshot, status = collect_worker_backlog_command("docker compose exec -T traceguard-worker traceguard worker-backlog-snapshot")

        self.assertIsNone(snapshot)
        self.assertEqual(status, "unavailable_command_exit_1")
