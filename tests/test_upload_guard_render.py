import importlib.util
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
import yaml

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('upload_guard_render', ROOT / 'deploy/upload-guard/render.py')
renderer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renderer)


class UploadGuardRenderTests(unittest.TestCase):
    def test_candidate_prometheus_alerts_cover_admission_timeout_restart_and_health(self):
        path = ROOT / "deploy/upload-guard/prometheus-alerts.yml"
        model = yaml.safe_load(path.read_text(encoding="utf-8"))
        alerts = model["groups"][0]["rules"]
        names = {rule["alert"] for rule in alerts}
        self.assertEqual(names, {
            "TraceGuardPrincipalAdmissionRejected",
            "TraceGuardPrincipalSessionNearLimit",
            "TraceGuardPrincipalUpstreamTimeouts",
            "TraceGuardGatewayRestarted",
            "TraceGuardGatewayHealthFailed",
        })
        expressions = "\n".join(rule["expr"] for rule in alerts)
        for metric in (
            "gateway_principal_session_rejections_total",
            "gateway_principal_active_sessions",
            "gateway_principal_upstream_timeouts_total",
            "container_start_time_seconds",
            "probe_success",
        ):
            self.assertIn(metric, expressions)
        self.assertIn("on() group_left()", expressions)
        self.assertIn("changes(container_start_time_seconds", expressions)
        self.assertNotIn("increase(container_start_time_seconds", expressions)
        serialized = path.read_text(encoding="utf-8")
        self.assertNotIn("Bearer ", serialized)
        self.assertNotIn("Authorization", serialized)
        test_model = yaml.safe_load((ROOT / "deploy/upload-guard/prometheus-alerts.test.yml").read_text(encoding="utf-8"))
        self.assertEqual(len(test_model["tests"][0]["alert_rule_test"]), len(names))
        self.assertEqual(test_model["rule_files"], ["prometheus-alerts.yml"])
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name in ['docker-compose.yml', 'deploy/nginx/traceguard.conf', 'deploy/upload-guard/haproxy.cfg']:
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
        patcher = patch.object(renderer, 'REPO', self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.out = self.root / 'generated spaces'

    def modify(self, change):
        path = self.root / 'docker-compose.yml'
        data = yaml.safe_load(path.read_text())
        change(data)
        path.write_text(yaml.safe_dump(data, sort_keys=False))

    def test_only_guard_publishes_and_new_mounts_fail_on_missing_files(self):
        model = renderer.render(self.out)
        self.assertEqual([n for n,s in model['services'].items() if s.get('ports')], ['upload-guard'])
        for name, service in model['services'].items():
            if name.startswith('traceguard-gateway-'):
                self.assertEqual(
                    service['environment']['TRACEGUARD_GATEWAY_METRICS_ALLOW_CIDRS'],
                    '${TRACEGUARD_GATEWAY_METRICS_ALLOW_CIDRS:-}',
                )
        for mount in model['services']['upload-guard']['volumes']:
            self.assertFalse(mount['bind']['create_host_path'])
            self.assertTrue(mount['read_only'])
        self.assertEqual(str(self.out / 'haproxy.cfg'), model['services']['upload-guard']['volumes'][0]['source'])
        self.assertNotIn('edge', model['services']['reverse-proxy']['networks'])
        self.assertEqual(model['services']['upload-guard']['restart'], 'on-failure:3')

    def test_additional_published_port_is_rejected_before_writing(self):
        self.modify(lambda data: data['services']['postgres'].update(ports=['5432:5432']))
        with self.assertRaises(ValueError): renderer.render(self.out)
        self.assertFalse(self.out.exists())

    def test_host_network_is_rejected(self):
        self.modify(lambda data: data['services']['mcp-backend-proxy'].update(network_mode='host'))
        with self.assertRaises(ValueError): renderer.render(self.out)

    def test_untrusted_hop_member_is_rejected(self):
        self.modify(lambda data: data['services']['mcp-backend-proxy']['networks'].append('upload_hop'))
        with self.assertRaises(ValueError): renderer.render(self.out)

    def test_listener_drift_is_rejected(self):
        path = self.root / 'deploy/nginx/traceguard.conf'
        path.write_text(path.read_text().replace('listen 8443 ssl;', 'listen 9443 ssl;'))
        with self.assertRaises(ValueError): renderer.render(self.out)

    def test_interpolation_marker_in_output_path_is_rejected(self):
        with self.assertRaises(ValueError): renderer.render(self.root / "unsafe$dollar")
