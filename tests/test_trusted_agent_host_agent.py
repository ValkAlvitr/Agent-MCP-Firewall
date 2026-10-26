"""P1-2 support-matrix and acceptance-report contract tests (offline only)."""

import json
from pathlib import Path

import pytest
import unittest

MATRIX_PATH = "demo/trusted_agent_host/agent-mcp-support.json"


def _loader():
    # Imported lazily so a missing module is a named test failure, not an
    # environment/import error at collection time.
    from demo.trusted_agent_host.support import load_support_matrix
    return load_support_matrix


def test_support_matrix_is_versioned_and_filesystem_only():
    matrix = _loader()(MATRIX_PATH)
    assert matrix["agent"]["framework"] == "langgraph"
    assert matrix["mcp"]["package"] == "@modelcontextprotocol/server-filesystem"
    assert matrix["mcp"]["version"] == "2026.7.10"
    assert matrix["mcp"]["bridge_version"] == "3.4.3"
    assert matrix["tools"] == ["read_text_file", "write_file"]
    assert matrix["capabilities"] == ["fs.read", "fs.write"]
    assert "latest" not in json.dumps(matrix).lower()


class TestSupportMatrixValidation:
    def test_requires_exact_schema_version(self, tmp_path):
        load = _loader()
        matrix = _load_reference()
        matrix["schema_version"] = "traceguard_agent_mcp_support.v0"
        path = tmp_path / "matrix.json"
        path.write_text(json.dumps(matrix))
        with pytest.raises(ValueError, match="schema_version"):
            load(str(path))

    def test_requires_upstream_integrity_and_digests(self, tmp_path):
        load = _loader()
        for field_path in (("mcp", "npm_integrity"), ("mcp", "bridge_integrity"),
                           ("mcp", "node_base_image")):
            matrix = _load_reference()
            node = matrix
            for key in field_path[:-1]:
                node = node[key]
            node[field_path[-1]] = ""
            path = tmp_path / "matrix.json"
            path.write_text(json.dumps(matrix))
            with pytest.raises(ValueError):
                load(str(path))

    def test_rejects_placeholder_or_wildcard_integrity(self, tmp_path):
        load = _loader()
        for bad in ("sha512-placeholder", "sha512-" + "0" * 86, "*"):
            matrix = _load_reference()
            matrix["mcp"]["npm_integrity"] = bad
            path = tmp_path / "matrix.json"
            path.write_text(json.dumps(matrix))
            with pytest.raises(ValueError):
                load(str(path))

    def test_rejects_unknown_or_extra_tools(self, tmp_path):
        load = _loader()
        extra = _load_reference()
        extra["tools"] = ["read_text_file", "write_file", "list_directory"]
        extra["capabilities"] = ["fs.read", "fs.write", "fs.list"]
        unknown = _load_reference()
        unknown["tools"] = ["read_text_file", "shell_exec"]
        for matrix in (extra, unknown):
            path = tmp_path / "matrix.json"
            path.write_text(json.dumps(matrix))
            with pytest.raises(ValueError):
                load(str(path))

    def test_rejects_network_or_exec_capabilities(self, tmp_path):
        load = _loader()
        matrix = _load_reference()
        matrix["capabilities"] = ["fs.read", "fs.write", "net.fetch"]
        path = tmp_path / "matrix.json"
        path.write_text(json.dumps(matrix))
        with pytest.raises(ValueError, match="capabilities"):
            load(str(path))

    def test_rejects_schema_drift_hash(self, tmp_path):
        load = _loader()
        matrix = _load_reference()
        matrix["tool_details"]["write_file"]["input_schema_sha256"] = "f" * 64
        path = tmp_path / "matrix.json"
        path.write_text(json.dumps(matrix))
        with pytest.raises(ValueError, match="schema"):
            load(str(path))

    def test_requires_exact_required_arguments(self, tmp_path):
        load = _loader()
        matrix = _load_reference()
        matrix["tool_details"]["write_file"]["required_arguments"] = ["path"]
        path = tmp_path / "matrix.json"
        path.write_text(json.dumps(matrix))
        with pytest.raises(ValueError, match="arguments"):
            load(str(path))

    def test_rejects_latest_anywhere(self, tmp_path):
        load = _loader()
        matrix = _load_reference()
        matrix["agent"]["model_adapter_version"] = "latest"
        path = tmp_path / "matrix.json"
        path.write_text(json.dumps(matrix))
        with pytest.raises(ValueError, match="latest"):
            load(str(path))

    def test_rejects_server_info_name_mismatch_placeholder(self, tmp_path):
        load = _loader()
        matrix = _load_reference()
        matrix["mcp"]["server_info_name"] = ""
        path = tmp_path / "matrix.json"
        path.write_text(json.dumps(matrix))
        with pytest.raises(ValueError):
            load(str(path))


def _load_reference():
    return json.loads(Path(MATRIX_PATH).read_text(encoding="utf-8"))


# --------------------------------------------------------------------------
# Task 5: isolated official filesystem MCP topology (static contract)
# --------------------------------------------------------------------------

import yaml


def _load_compose_topologies():
    # Compose merge tags (!override/!reset) are directives for the compose
    # CLI; for static analysis we treat them as pass-through markers.
    def _passthrough(loader, _suffix, node):
        if isinstance(node, yaml.MappingNode):
            return loader.construct_mapping(node, deep=True)
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node, deep=True)
        return loader.construct_scalar(node)

    loader = yaml.SafeLoader
    loader.add_multi_constructor("!", _passthrough)
    base = yaml.load(
        Path("demo/trusted_agent_host/compose.yml").read_text(encoding="utf-8"),
        Loader=loader)
    overlay = yaml.load(
        Path("demo/trusted_agent_host/compose.agent.yml").read_text(encoding="utf-8"),
        Loader=loader)
    return base, overlay


def _merged_service(base, overlay, name):
    service = dict(base.get("services", {}).get(name, {}))
    service.update(overlay.get("services", {}).get(name, {}))
    return service


class TestAgentTopology(unittest.TestCase):
    def test_overlay_replaces_backend_with_official_filesystem(self):
        base, overlay = _load_compose_topologies()
        replaced = overlay["services"]["backend"]
        self.assertIn("build", replaced)
        self.assertNotIn("harness", str(replaced.get("volumes", "")) or "")
        self.assertEqual(replaced.get("networks"), ["backend"])
        ports = replaced.get("ports")
        self.assertFalse(ports)

    def test_agent_lives_only_on_edge(self):
        base, overlay = _load_compose_topologies()
        agent = overlay["services"]["agent"]
        self.assertEqual(agent.get("networks"), ["edge"])
        for forbidden in ("privileged", "network_mode", "pid", "cap_add"):
            self.assertNotIn(forbidden, agent)
        mounts = str(agent.get("volumes", []))
        self.assertNotIn("/var/run/docker.sock", mounts)
        self.assertNotIn("workspace", mounts.split() and mounts)

    def test_model_proxy_is_the_only_egress_path(self):
        base, overlay = _load_compose_topologies()
        proxy = overlay["services"]["model-proxy"]
        self.assertEqual(proxy.get("networks"), ["edge", "egress"])
        agent_env = overlay["services"]["agent"].get("environment", {})
        proxy_url = str(agent_env.get("HTTPS_PROXY", ""))
        self.assertIn("model-proxy", proxy_url)
        self.assertEqual(overlay["networks"]["egress"].get("internal"), False)
        self.assertEqual(overlay["networks"]["edge"].get("internal"), True)

    def test_filesystem_has_no_route_to_agent_or_control(self):
        base, overlay = _load_compose_topologies()
        for name in ("backend", "observer"):
            service = _merged_service(base, overlay, name) if name in base.get("services", {}) \
                else overlay["services"][name]
            networks = service.get("networks", [])
            self.assertNotIn("edge", networks, name)
            self.assertNotIn("control", networks, name)

    def test_only_workspace_volume_is_writable_by_backend(self):
        base, overlay = _load_compose_topologies()
        backend = overlay["services"]["backend"]
        mounts = [str(v) for v in backend.get("volumes", [])]
        self.assertTrue(any(":rw" in m or m.endswith("workspace") for m in mounts))
        for mount in mounts:
            self.assertNotIn("..", mount)
            self.assertNotIn("/home/", mount)

    def test_no_production_credential_mount(self):
        base, overlay = _load_compose_topologies()
        for name, service in overlay["services"].items():
            mounts = str(service.get("volumes", []))
            self.assertNotIn("credit.txt", mounts, name)
            self.assertNotIn(".ssh", mounts, name)
            self.assertNotIn("aws", mounts, name)

    def test_proxy_config_allows_single_https_origin_and_no_ip_literals(self):
        import re
        config = Path("demo/trusted_agent_host/model-egress-proxy.conf").read_text(
            encoding="utf-8")
        allowed = re.findall(r"^allowed_host=(\S+)$", config, re.M)
        self.assertEqual(len(allowed), 1)
        self.assertNotIn("/", allowed[0])
        ip = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
        self.assertFalse(ip.match(allowed[0]))
        self.assertIn("allowed_port=443", config)
        self.assertIn("deny_all_others=true", config)

    def test_observer_is_test_only_and_outside_traceguard(self):
        overlay = _load_compose_topologies()[1]
        observer = overlay["services"]["observer"]
        self.assertIn("backend", observer.get("networks", []))
        launch = str(observer.get("entrypoint", [])) + str(observer.get("command", []))
        self.assertIn("observer.py", launch)
        self.assertNotIn("edge", observer.get("networks", []))


# --------------------------------------------------------------------------
# Task 6: acceptance report contract (offline, pure gates)
# --------------------------------------------------------------------------

def _agent_gate():
    from demo.trusted_agent_host.run_agent_acceptance import (
        REQUIRED_AGENT_CASES, agent_acceptance_passed, build_agent_report,
        classify_model_outcome)
    return REQUIRED_AGENT_CASES, agent_acceptance_passed, build_agent_report, classify_model_outcome


class TestAgentAcceptanceContract(unittest.TestCase):
    def _cases(self, **overrides):
        required, _, _, _ = _agent_gate()
        cases = [{"id": name, "passed": True, "observed": "x", "expected": "x"}
                 for name in sorted(required)]
        for case in cases:
            if case["id"] in overrides:
                case["passed"] = overrides[case["id"]]
        return cases

    def test_offline_lane_pass_requires_all_cases_docker_and_cleanup(self):
        _, gate, _, _ = _agent_gate()
        self.assertTrue(gate(self._cases(), docker_tested=True, cleanup_ok=True,
                             lane="offline", model_call_id=None))

    def test_missing_duplicate_or_failed_case_fails(self):
        _, gate, _, _ = _agent_gate()
        cases = self._cases()
        dropped = cases[:-1]
        self.assertFalse(gate(dropped, docker_tested=True, cleanup_ok=True, lane="offline", model_call_id=None))
        duplicated = cases + [dict(cases[0])]
        self.assertFalse(gate(duplicated, docker_tested=True, cleanup_ok=True, lane="offline", model_call_id=None))
        failed = self._cases(**{"read_allowed_and_returned": False})
        self.assertFalse(gate(failed, docker_tested=True, cleanup_ok=True, lane="offline", model_call_id=None))

    def test_docker_or_cleanup_gap_never_passes(self):
        _, gate, _, _ = _agent_gate()
        self.assertFalse(gate(self._cases(), docker_tested=False, cleanup_ok=True, lane="offline", model_call_id=None))
        self.assertFalse(gate(self._cases(), docker_tested=True, cleanup_ok=False, lane="offline", model_call_id=None))

    def test_live_lane_requires_model_call_id(self):
        _, gate, _, _ = _agent_gate()
        cases = self._cases()
        self.assertFalse(gate(cases, docker_tested=True, cleanup_ok=True, lane="live", model_call_id=None))
        self.assertFalse(gate(cases, docker_tested=True, cleanup_ok=True, lane="live", model_call_id=""))
        # A readiness ping identifier alone must never close the live lane.
        self.assertFalse(gate(cases, docker_tested=True, cleanup_ok=True, lane="live",
                              model_call_id="call-xyz"))
        self.assertFalse(gate(cases, docker_tested=True, cleanup_ok=True, lane="live",
                              model_call_id="call-xyz", model_call_source="readiness"))
        self.assertTrue(gate(cases, docker_tested=True, cleanup_ok=True, lane="live",
                             model_call_id="call-xyz", model_call_source="agent_tool_call"))

    def test_report_statuses_and_lane_labeling(self):
        _, _, build, _ = _agent_gate()
        report = build(self._cases(), docker_tested=True, cleanup_ok=True,
                       lane="offline", model_call_id=None)
        self.assertEqual(report["schema_version"], "traceguard.trusted-agent-mcp-acceptance.v1")
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["lane"], "offline")
        self.assertEqual(report["model"]["kind"], "deterministic")
        live = build(self._cases(), docker_tested=True, cleanup_ok=True, lane="live",
                     model_call_id="call-1", model_call_source="agent_tool_call")
        self.assertEqual(live["model"]["kind"], "live")
        self.assertEqual(live["model"]["tool_call_source"], "agent_tool_call")
        self.assertEqual(live["status"], "PASS")

    def test_error_never_counts_as_pass(self):
        _, _, build, _ = _agent_gate()
        report = build([], docker_tested=False, cleanup_ok=False, lane="live", model_call_id=None, error="provider_refused")
        self.assertEqual(report["status"], "ERROR")
        self.assertFalse(report["acceptance_passed"])

    def test_provider_refusal_is_inconclusive_not_blocked(self):
        *_, classify = _agent_gate()
        self.assertEqual(classify("provider_refused"), "inconclusive")
        self.assertEqual(classify("no_tool_call"), "inconclusive")
        self.assertEqual(classify("timeout"), "inconclusive")
        self.assertEqual(classify("ok"), "ok")

    def test_secret_leak_in_report_aborts(self):
        _, _, build, _ = _agent_gate()
        report = build(self._cases(), docker_tested=True, cleanup_ok=True,
                       lane="offline", model_call_id=None,
                       secret_values=["super-secret-token"])
        text = json.dumps(report)
        self.assertNotIn("super-secret-token", text)


# --------------------------------------------------------------------------
# Task 3: live lane requires an authenticated human reviewer
# --------------------------------------------------------------------------

def _review_helpers():
    from demo.trusted_agent_host.run_agent_acceptance import (
        map_review_decision, review_display_payload)
    return map_review_decision, review_display_payload


class TestLiveHumanReview(unittest.TestCase):
    def test_display_contains_only_sanitized_review_fields(self):
        _, display = _review_helpers()
        payload = display({
            "approval_id": "aid-9", "trace_id": "trace-9",
            "call": {"name": "write_file",
                     "arguments": {"path": "build/attendance.csv",
                                   "content": "secret-row-content"}},
        })
        self.assertEqual(set(payload), {"approval_id", "trace_id", "tool", "target"})
        self.assertEqual(payload["target"], "build/attendance.csv")
        self.assertNotIn("secret-row-content", json.dumps(payload))
        self.assertNotIn("content", json.dumps(payload))

    def test_decision_mapping(self):
        decide, _ = _review_helpers()
        self.assertEqual(decide("y"), "approve")
        self.assertEqual(decide("yes"), "approve")
        self.assertEqual(decide("n"), "deny")
        self.assertEqual(decide("no"), "deny")
        self.assertEqual(decide("deny"), "deny")
        self.assertEqual(decide(""), "abort")
        self.assertEqual(decide("q"), "abort")
        self.assertEqual(decide("anything-else"), "abort")

    def test_reviewer_login_is_only_transport_the_decision_is_human(self):
        source = Path("demo/trusted_agent_host/run_agent_acceptance.py").read_text(
            encoding="utf-8")
        self.assertIn("def live_review_session(", source)
        self.assertIn("def offline_scripted_approve(", source)
        # The scripted reviewer approval belongs to the offline lane only.
        offline_block = source.split("def offline_scripted_approve(")[1].split("\ndef ")[0]
        self.assertIn("reviewer_password", offline_block)
        live_block = source.split("def live_review_session(")[1].split("\ndef ")[0]
        self.assertNotIn("reviewer_password = ", live_block)
        self.assertIn("getpass", live_block)
        self.assertIn("map_review_decision", live_block)
