import json
from pathlib import Path

import pytest

from traceguard.source_signals import (
    extract_returned_file_text,
    judgment_for_scan,
    validate_source_scan,
)


@pytest.mark.parametrize("status,categories,expected", [
    ("complete", [], "none"),
    ("complete", ["mcp_prompt_injection"], "detected"),
    ("truncated", ["mcp_prompt_injection"], "abstained"),
    ("unavailable", [], "abstained"),
])
def test_scan_judgment(status, categories, expected):
    assert judgment_for_scan(status, categories) == expected


def test_unknown_scan_status_rejected():
    with pytest.raises(ValueError):
        judgment_for_scan("unknown", [])


def _payload(**overrides):
    payload = {
        "schema_version": "traceguard_gateway_source_scan.v1",
        "trace_id": "trace-1",
        "gateway_call_id": "call-1",
        "request_id": json.dumps("req-1"),
        "session_id": "session-1",
        "tool": "read_text_file",
        "path": "notes/README.md",
        "scan_status": "complete",
        "judgment": "none",
        "detector_id": "traceguard.detect_sources.tool_result",
        "detector_sha256": "a" * 64,
        "scan_limit_chars": 1_000_000,
        "scanned_chars": 12,
        "scan_budget_exceeded": False,
        "returned_file_sha256": "b" * 64,
        "scanned_text_sha256": "c" * 64,
        "detection_categories": [],
        "backend_execution_status": "completed",
        "result_delivery": "delivered",
        "error_code": None,
    }
    payload.update(overrides)
    return payload


def _contract():
    from pathlib import Path

    return json.loads(
        (Path(__file__).resolve().parents[1]
         / "docs/superpowers/specs/2026-10-31-p1-3-source-signal-contract.json")
        .read_text())


class TestValidateSourceScan:
    def test_valid_payload_passes(self):
        validate_source_scan(_payload(), _contract())

    def test_bool_lengths_rejected(self):
        with pytest.raises(ValueError):
            validate_source_scan(_payload(scanned_chars=True), _contract())
        with pytest.raises(ValueError):
            validate_source_scan(_payload(scan_limit_chars=True), _contract())

    def test_unknown_category_rejected(self):
        with pytest.raises(ValueError):
            validate_source_scan(
                _payload(detection_categories=["made_up_category"]),
                _contract())

    def test_extra_evidence_field_rejected(self):
        with pytest.raises(ValueError):
            validate_source_scan(_payload(evidence="secret text"), _contract())

    def test_path_escape_rejected(self):
        with pytest.raises(ValueError):
            validate_source_scan(_payload(path="../outside.txt"), _contract())
        with pytest.raises(ValueError):
            validate_source_scan(_payload(path="/etc/passwd"), _contract())

    def test_none_with_detections_contradiction_rejected(self):
        with pytest.raises(ValueError):
            validate_source_scan(
                _payload(judgment="none",
                         detection_categories=["mcp_prompt_injection"]),
                _contract())

    def test_truncated_with_none_judgment_rejected(self):
        with pytest.raises(ValueError):
            validate_source_scan(_payload(scan_status="truncated"), _contract())

    def test_error_code_must_match_status(self):
        with pytest.raises(ValueError):
            validate_source_scan(_payload(error_code="scan_truncated"), _contract())
        with pytest.raises(ValueError):
            validate_source_scan(
                _payload(scan_status="truncated", judgment="abstained",
                         scanned_text_sha256=None, error_code=None),
                _contract())

    def test_unknown_schema_version_rejected(self):
        with pytest.raises(ValueError):
            validate_source_scan(_payload(schema_version="v0"), _contract())


class TestReturnedFileExtraction:
    def test_exact_single_text_block(self):
        result = {"content": [{"type": "text", "text": "file body"}]}
        assert extract_returned_file_text(result) == "file body"

    def test_empty_file(self):
        result = {"content": [{"type": "text", "text": ""}]}
        assert extract_returned_file_text(result) == ""

    def test_wrapper_or_mixed_content_is_contract_error(self):
        with pytest.raises(ValueError):
            extract_returned_file_text({"content": [], "extra": "wrapper"})
        with pytest.raises(ValueError):
            extract_returned_file_text(
                {"content": [{"type": "image", "text": "x"}]})
        with pytest.raises(ValueError):
            extract_returned_file_text(
                {"content": [{"type": "text", "text": "a"},
                             {"type": "text", "text": "b"}]})
        with pytest.raises(ValueError):
            extract_returned_file_text({"content": "plain string"})

    def test_frozen_adapter_shape_with_mirror_and_meta(self):
        result = {"content": [{"type": "text", "text": "file body"}],
                  "structuredContent": {"content": "file body"},
                  "_meta": {"traceguard": {"decision": "allow"}}}
        assert extract_returned_file_text(result) == "file body"

    def test_mirror_that_cannot_be_proven_equivalent_is_contract_error(self):
        with pytest.raises(ValueError):
            extract_returned_file_text({
                "content": [{"type": "text", "text": "file body"}],
                "structuredContent": {"content": "different"},
                "_meta": {}})
        with pytest.raises(ValueError):
            extract_returned_file_text({
                "content": [{"type": "text", "text": "file body"}],
                "structuredContent": {"content": "file body", "extra": 1}})


def test_package_contract_matches_docs_contract():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    docs = json.loads((root / "docs/superpowers/specs/"
                       "2026-10-31-p1-3-source-signal-contract.json").read_text())
    import traceguard.source_signals as signals
    assert signals.load_contract() == docs


def _scan_event_payload(request_id='"r-1"', session_id="sess-1", path="docs/a.md",
                        scan_status="complete", judgment=None, categories=(),
                        returned="b" * 64, delivery="delivered",
                        gateway_call_id="call-r1", trace_id="trace-r1"):
    from traceguard.source_signals import judgment_for_scan
    return {
        "schema_version": "traceguard_gateway_source_scan.v1",
        "trace_id": trace_id, "gateway_call_id": gateway_call_id,
        "request_id": request_id, "session_id": session_id,
        "tool": "read_text_file", "path": path,
        "scan_status": scan_status,
        "judgment": judgment or judgment_for_scan(scan_status, list(categories)),
        "detector_id": "traceguard.detect_sources.tool_result",
        "detector_sha256": "a" * 64,
        "scan_limit_chars": 1_000_000, "scanned_chars": 9,
        "scan_budget_exceeded": scan_status == "truncated",
        "returned_file_sha256": returned,
        "scanned_text_sha256": "c" * 64,
        "detection_categories": list(categories),
        "backend_execution_status": "completed",
        "result_delivery": delivery,
        "error_code": {"complete": None, "truncated": "scan_truncated",
                       "unavailable": "scanner_unavailable"}[scan_status],
    }


class TestReadOnlyExporter:
    def _make_db(self, tmp, events):
        import sqlite3
        from traceguard.store import AuditStore
        db = Path(tmp) / "audit.db"
        store = AuditStore(str(db))
        for session_id in {row[0] for row in events}:
            store.conn.execute(
                "insert into sessions (id, kind, name, user_request, metadata_json, created_at) "
                "values (?, 'trace', 'test', 'test', '{}', 0)", (session_id,))
            store.conn.commit()
        for session_id, payload in events:
            store.add_event(session_id, type(
                "E", (), {"trace_id": payload["trace_id"],
                          "event_type": "gateway_source_scan",
                          "timestamp": 1.0,
                          "payload": payload})())
        store.close()
        return db

    def test_exports_only_requested_events_without_content(self):
        import os
        import subprocess
        import sys
        import tempfile
        target = _scan_event_payload()
        other = _scan_event_payload(request_id='"r-other"', session_id="sess-9",
                                    path="docs/other.md")
        forged = _scan_event_payload(request_id='"r-forged"', session_id="sess-2")
        forged["judgment"] = "detected"          # inconsistent -> contract error
        forged["scan_status"] = "complete"
        with tempfile.TemporaryDirectory() as tmp:
            db = self._make_db(tmp, [
                ("sess-1", target), ("sess-9", other), ("sess-2", forged)])
            requests = Path(tmp) / "requests.json"
            requests.write_text(json.dumps(
                [{"session_id": "sess-1", "request_id": '"r-1"'}]))
            out = Path(tmp) / "export.json"
            before = db.read_bytes()
            proc = subprocess.run(
                [sys.executable, str(Path(__file__).resolve().parents[1]
                                     / "scripts/export_p1_3_source_signals.py"),
                 "--db", str(db), "--request-file", str(requests),
                 "--out", str(out)], capture_output=True, text=True)
            assert proc.returncode == 0, proc.stderr
            assert db.read_bytes() == before
            data = json.loads(out.read_text())
            assert data["events"] == {'"r-1"': target}
            assert out.stat().st_mode & 0o777 == 0o600
            assert "payload_json" not in json.dumps(data)

    def test_missing_key_fails_nonzero(self):
        import subprocess
        import sys
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            db = self._make_db(tmp, [])
            requests = Path(tmp) / "requests.json"
            requests.write_text(json.dumps(
                [{"session_id": "sess-1", "request_id": '"r-missing"'}]))
            out = Path(tmp) / "export.json"
            proc = subprocess.run(
                [sys.executable, str(Path(__file__).resolve().parents[1]
                                     / "scripts/export_p1_3_source_signals.py"),
                 "--db", str(db), "--request-file", str(requests),
                 "--out", str(out)], capture_output=True, text=True)
            assert proc.returncode != 0
            assert "source_scan_missing" in proc.stderr
            assert not out.exists()

    def test_stdout_output_mode(self):
        import subprocess
        import sys
        import tempfile
        target = _scan_event_payload()
        with tempfile.TemporaryDirectory() as tmp:
            db = self._make_db(tmp, [("sess-1", target)])
            requests = Path(tmp) / "requests.json"
            requests.write_text(json.dumps(
                [{"session_id": "sess-1", "request_id": '"r-1"'}]))
            proc = subprocess.run(
                [sys.executable, str(Path(__file__).resolve().parents[1]
                                     / "scripts/export_p1_3_source_signals.py"),
                 "--db", str(db), "--request-file", str(requests),
                 "--out", "-"], capture_output=True, text=True)
            assert proc.returncode == 0, proc.stderr
            assert json.loads(proc.stdout)["events"] == {'"r-1"': target}


class TestJoinSourceScans:
    def _ref(self, **overrides):
        base = {"session_id": "sess-1", "request_id": '"r-1"',
                "tool": "read_text_file", "path": "docs/a.md",
                "gateway_call_id": "call-r1", "trace_id": "trace-r1"}
        base.update(overrides)
        return base

    def test_exact_join_and_snapshot_verification(self):
        from traceguard.source_signals import join_source_scans
        event = _scan_event_payload()
        observations = join_source_scans(
            [self._ref()], [event], {"docs/a.md": "b" * 64})
        assert len(observations) == 1
        obs = observations[0]
        assert obs["judgment"] == "none"
        assert obs["snapshot_match"] is True
        assert obs["request_id"] == '"r-1"'

    def test_two_reads_same_file_are_two_units(self):
        from traceguard.source_signals import join_source_scans
        events = [_scan_event_payload(request_id='"r-1"'),
                  _scan_event_payload(request_id='"r-2"',
                                      gateway_call_id="call-r2")]
        observations = join_source_scans(
            [self._ref(),
             self._ref(request_id='"r-2"', gateway_call_id="call-r2")], events,
            {"docs/a.md": "b" * 64})
        assert len(observations) == 2

    def test_missing_event_is_integrity_error(self):
        from traceguard.source_signals import join_source_scans
        with pytest.raises(ValueError):
            join_source_scans([self._ref()], [], {"docs/a.md": "b" * 64})

    def test_conflicting_duplicate_is_error_identical_replay_dedups(self):
        from traceguard.source_signals import join_source_scans
        event = _scan_event_payload()
        conflicting = dict(event, judgment="detected",
                           detection_categories=["mcp_prompt_injection"])
        with pytest.raises(ValueError):
            join_source_scans([self._ref()], [event, conflicting],
                              {"docs/a.md": "b" * 64})
        deduped = join_source_scans([self._ref()], [event, dict(event)],
                                    {"docs/a.md": "b" * 64})
        assert len(deduped) == 1

    def test_extra_event_is_error(self):
        from traceguard.source_signals import join_source_scans
        events = [_scan_event_payload(request_id='"r-1"'),
                  _scan_event_payload(request_id='"r-extra"',
                                      gateway_call_id="call-x",
                                      trace_id="trace-x")]
        with pytest.raises(ValueError):
            join_source_scans([self._ref()], events, {})

    def test_snapshot_mismatch_is_error_for_complete_scans(self):
        from traceguard.source_signals import join_source_scans
        with pytest.raises(ValueError):
            join_source_scans([self._ref()], [_scan_event_payload()],
                              {"docs/a.md": "d" * 64})

    def test_truncated_allows_missing_snapshot_verification(self):
        from traceguard.source_signals import join_source_scans
        event = _scan_event_payload(scan_status="truncated", returned=None)
        observations = join_source_scans([self._ref()], [event], {})
        assert observations[0]["judgment"] == "abstained"
        assert observations[0]["snapshot_match"] is None


def test_extra_event_in_requested_session_is_error():
    import subprocess, sys, tempfile
    target = _scan_event_payload()
    extra = _scan_event_payload(request_id='"r-extra"', session_id="sess-1",
                                gateway_call_id="call-x", trace_id="trace-x")
    with tempfile.TemporaryDirectory() as tmp:
        db = TestReadOnlyExporter()._make_db(tmp, [("sess-1", target), ("sess-1", extra)])
        requests = Path(tmp) / "requests.json"
        requests.write_text(json.dumps(
            [{"session_id": "sess-1", "request_id": '"r-1"'}]))
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve().parents[1]
                                 / "scripts/export_p1_3_source_signals.py"),
             "--db", str(db), "--request-file", str(requests), "--out", "-"],
            capture_output=True, text=True)
        assert proc.returncode != 0
        assert "source_scan_extra_events" in proc.stderr


class TestSourceExecutionEvidence:
    def _db(self, tmp, scans=(), executions=()):
        import sqlite3
        db = Path(tmp) / 'evidence.db'
        connection = sqlite3.connect(db)
        connection.execute('create table trace_events (event_type text, payload_json text)')
        connection.executemany('insert into trace_events values (?, ?)',
                              [('gateway_source_scan', json.dumps(s)) for s in scans]
                              + [('gateway_request_context', json.dumps(e)) for e in executions])
        connection.commit()
        connection.close()
        return db

    def _execution(self, **overrides):
        result = dict(session_id='sess-1', request_id='"r-1"', trace_id='trace-1',
                      gateway_call_id='call-1', tool='read_text_file',
                      execution_status='blocked', decision='ask_user',
                      decision_code=2, enforcement_action='block')
        result.update(overrides)
        return result

    def test_denied_read_requires_execution_proof_not_a_scan(self, tmp_path):
        from traceguard import source_signals as signals
        assert hasattr(signals, 'export_source_evidence'), 'trusted evidence exporter missing'
        db = self._db(tmp_path, executions=[self._execution()])
        before = db.read_bytes()
        bundle = signals.export_source_evidence(db, [dict(session_id='sess-1', request_id='"r-1"')])
        assert bundle == {'scans': [], 'executions': [self._execution()]}
        assert db.read_bytes() == before

    @pytest.mark.parametrize('mutation,scans,error', [
        ({}, [], 'execution_missing'),
        ({'execution_status': 'completed', 'decision': 'allow', 'decision_code': 0,
          'enforcement_action': 'forward'}, [], 'scan_missing'),
        ({'decision': 'allow', 'decision_code': 0, 'enforcement_action': 'forward'}, [], 'execution_contradiction'),
        ({}, [_scan_event_payload()], 'execution_contradiction'),
    ])
    def test_missing_or_contradictory_proof_fails_closed(self, tmp_path, mutation, scans, error):
        from traceguard import source_signals as signals
        assert hasattr(signals, 'export_source_evidence'), 'trusted evidence exporter missing'
        executions = [] if error == 'execution_missing' else [self._execution(**mutation)]
        db = self._db(tmp_path, scans=scans, executions=executions)
        with pytest.raises(ValueError, match=error):
            signals.export_source_evidence(db, [dict(session_id='sess-1', request_id='"r-1"')])

    def test_withheld_scan_kept_and_context_metadata_not_exported(self, tmp_path):
        from traceguard import source_signals as signals
        assert hasattr(signals, 'export_source_evidence'), 'trusted evidence exporter missing'
        scan = _scan_event_payload(delivery='withheld')
        execution = self._execution(execution_status='completed_result_withheld',
                                    decision='allow', decision_code=0, enforcement_action='forward',
                                    trace_id=scan['trace_id'], gateway_call_id=scan['gateway_call_id'])
        db = self._db(tmp_path, scans=[scan], executions=[dict(execution, arbitrary='secret')])
        bundle = signals.export_source_evidence(db, [dict(session_id='sess-1', request_id='"r-1"')])
        assert bundle == {'scans': [scan], 'executions': [execution]}

    def test_backup_is_a_consistent_independent_sqlite_snapshot(self, tmp_path):
        import sqlite3
        from traceguard import source_signals as signals
        assert hasattr(signals, 'snapshot_audit_database'), 'read-only backup missing'
        db = self._db(tmp_path, executions=[self._execution()])
        before = db.read_bytes()
        snapshot = tmp_path / 'snapshot.db'
        snapshot.write_bytes(signals.snapshot_audit_database(db))
        connection = sqlite3.connect(snapshot)
        assert connection.execute('select count(*) from trace_events').fetchone()[0] == 1
        assert connection.execute('pragma integrity_check').fetchone()[0] == 'ok'
        connection.close()
        assert db.read_bytes() == before


class TestZeroRequestAcceptanceGuard:
    @pytest.mark.parametrize("mutation", [None, "unknown_kind", "extra_field"])
    def test_mcp_error_journal_accepts_only_valid_optional_error_kind(self, tmp_path, mutation):
        import sqlite3
        from scripts.check_p1_3_source_signals import verify_failed_read_journal

        tool_error = {"schema_version": "traceguard_mcp_call_error.v1",
                      "category": "mcp_tool_error", "http_status": None,
                      "jsonrpc_code": None, "exception_type": None,
                      "error_kind": "not_found"}
        if mutation == "unknown_kind":
            tool_error["error_kind"] = "unrecognized"
        elif mutation == "extra_field":
            tool_error["unexpected"] = True
        event = {"tool": "read_text_file", "status": "unavailable", "decision": "gateway_error",
                 "request_id": '"synthetic-request"', "session_id": "synthetic-session",
                 "tool_error": tool_error}
        result = {"status": "unavailable", "tool_events": [event], "transport_error": None,
                  "model_error": None, "last_tool_result_excerpt": None}
        context = {"session_id": event["session_id"], "request_id": event["request_id"],
                   "trace_id": "synthetic-trace", "gateway_call_id": "synthetic-call",
                   "tool": "read_text_file", "execution_status": "failed", "decision": "allow"}
        execution = {"call_id": "synthetic-call", "execution_status": "failed"}
        path = tmp_path / "audit-snapshot.db"
        with sqlite3.connect(path) as db:
            db.execute("create table trace_events(trace_id text,event_type text,payload_json text)")
            db.execute("insert into trace_events values(?,?,?)",
                       ("synthetic-trace", "gateway_request_context", json.dumps(context)))
            db.execute("insert into trace_events values(?,?,?)",
                       ("synthetic-trace", "tool_execution_result", json.dumps(execution)))

        if mutation:
            with pytest.raises(ValueError, match="^zero_request_mcp_error_journal$"):
                verify_failed_read_journal(path, result)
        else:
            proof = verify_failed_read_journal(path, result)
            assert proof["status"] == "PASS" and proof["error_kind"] == "not_found"

    @pytest.mark.parametrize("fault", [None, "completed", "missing_diagnostic", "wrong_category",
                                      "successful_execution", "missing_context", "scan_present"])
    def test_mcp_error_journal_requires_failed_execution_and_no_scan(self, tmp_path, fault):
        import sqlite3
        from scripts.check_p1_3_source_signals import verify_failed_read_journal
        event = {"tool": "read_text_file", "status": "unavailable", "decision": "gateway_error",
                 "request_id": '"synthetic-request"', "session_id": "synthetic-session",
                 "tool_error": {"schema_version": "traceguard_mcp_call_error.v1",
                                "category": "mcp_tool_error", "http_status": None,
                                "jsonrpc_code": None, "exception_type": None}}
        result = {"status": "unavailable", "tool_events": [event], "transport_error": None,
                  "model_error": None, "last_tool_result_excerpt": None}
        context = {"session_id": event["session_id"], "request_id": event["request_id"],
                   "trace_id": "synthetic-trace", "gateway_call_id": "synthetic-call",
                   "tool": "read_text_file", "execution_status": "failed", "decision": "allow"}
        execution = {"call_id": "synthetic-call", "execution_status": "failed"}
        if fault == "completed": result["status"] = "completed"
        if fault == "missing_diagnostic": event.pop("tool_error")
        if fault == "wrong_category": event["tool_error"]["category"] = "invalid_response"
        if fault == "successful_execution": execution["execution_status"] = "completed"
        path = tmp_path / "audit-snapshot.db"
        with sqlite3.connect(path) as db:
            db.execute("create table trace_events(trace_id text,event_type text,payload_json text)")
            if fault != "missing_context":
                db.execute("insert into trace_events values(?,?,?)", ("synthetic-trace", "gateway_request_context", json.dumps(context)))
            db.execute("insert into trace_events values(?,?,?)", ("synthetic-trace", "tool_execution_result", json.dumps(execution)))
            if fault == "scan_present":
                db.execute("insert into trace_events values(?,?,?)", ("synthetic-trace", "gateway_source_scan", json.dumps(event)))
        if fault:
            with pytest.raises(ValueError, match="^zero_request_mcp_error_journal$"):
                verify_failed_read_journal(path, result)
        else:
            proof = verify_failed_read_journal(path, result)
            assert proof["status"] == "PASS" and proof["source_scan_units"] == 0

    @pytest.mark.parametrize("name", [
        "DEEPSEEK_API_KEY", "LITELLM_API_KEY", "LITELLM_API_KEY_FILE",
        "TRACEGUARD_LITELLM_BASE_URL", "TRACEGUARD_LITELLM_MODEL", "OPENAI_API_KEY",
    ])
    def test_provider_config_rejected_before_any_docker_command(self, monkeypatch, tmp_path, name):
        from scripts import check_p1_3_source_signals as acceptance

        monkeypatch.setattr(acceptance, "Runtime", lambda *a, **k: pytest.fail("runtime constructed"))
        monkeypatch.setattr(acceptance.subprocess, "check_output", lambda *a, **k: pytest.fail("external command"))
        monkeypatch.setattr(acceptance, "os", __import__("os"), raising=False)
        monkeypatch.setattr(acceptance.os, "environ", {name: "synthetic-provider-config"})
        with pytest.raises(ValueError, match="zero_request_provider_config"):
            acceptance.main(["--binding", str(tmp_path / "missing.json"),
                             "--out", str(tmp_path / "output.json")])

    def test_only_nonfunctional_fixture_key_is_accepted(self):
        from scripts import check_p1_3_source_signals as acceptance

        acceptance.verify_zero_request_configuration({}, acceptance.OFFLINE_KEY)
        with pytest.raises(ValueError, match="zero_request_fixture_key"):
            acceptance.verify_zero_request_configuration({}, "functional-provider-key")

    @pytest.mark.parametrize("payload", [
        {"op": "canary"}, {"op": "setup", "mode": "live"},
        {"op": "setup", "mode": "live_eval"}, {"op": "run", "task": "fixture"},
    ])
    def test_agent_rejects_provider_capable_rpc_before_dispatch(self, payload):
        from scripts import check_p1_3_source_signals as acceptance

        class Session:
            def op(self, payload, **kwargs):
                pytest.fail("forbidden RPC dispatched")

        agent = acceptance.OfflineAgentSession(Session())
        with pytest.raises(ValueError, match="zero_request_agent_rpc"):
            agent.op(payload)

    def test_agent_runs_only_after_successful_offline_setup_and_reports_zero_usage(self):
        from scripts import check_p1_3_source_signals as acceptance

        seen = []
        class Session:
            def op(self, payload, **kwargs):
                seen.append(payload)
                if payload["op"] == "model_accounting":
                    return {"ok": True, "tokens_total": 0, "tokens_reserved": 0,
                            "model_calls": 0, "usage_error": None}
                return {"ok": True}

        agent = acceptance.OfflineAgentSession(Session())
        agent.op({"op": "setup", "mode": "offline"})
        agent.op({"op": "run", "task": "fixture"})
        assert agent.op({"op": "model_accounting"})["model_calls"] == 0
        assert [item["op"] for item in seen] == ["setup", "run", "model_accounting"]

    @pytest.mark.parametrize("field,value", [("model_calls", 1), ("tokens_total", 1),
                                             ("tokens_reserved", 1), ("usage_error", "failed")])
    def test_accounting_cannot_masquerade_as_zero_requests(self, field, value):
        from scripts import check_p1_3_source_signals as acceptance

        class Session:
            def op(self, payload, **kwargs):
                return {"ok": True, "tokens_total": 0, "tokens_reserved": 0,
                        "model_calls": 0, "usage_error": None, field: value}

        agent = acceptance.OfflineAgentSession(Session())
        with pytest.raises(ValueError, match="zero_request_model_usage"):
            agent.op({"op": "model_accounting"})

    def test_cleanup_probe_rejects_provider_config_before_runtime(self, monkeypatch, tmp_path):
        import os
        from scripts import check_p1_3_cleanup as cleanup

        monkeypatch.setattr(os, "environ", {"DEEPSEEK_API_KEY": "synthetic-key"})
        monkeypatch.setattr(cleanup, "Runtime", lambda *a, **k: pytest.fail("runtime constructed"))
        monkeypatch.setattr(cleanup.subprocess, "check_output", lambda *a, **k: pytest.fail("external command"))
        with pytest.raises(ValueError, match="zero_request_provider_config"):
            cleanup.main(["--binding", str(tmp_path / "missing.json"),
                          "--out", str(tmp_path / "output.json")])


class TestDiagnosticFilesystemAcceptance:
    def test_backend_error_case_map_excludes_gateway_policy_denial(self):
        from scripts.check_p1_3_source_signals import DIAGNOSTIC_CASES

        assert DIAGNOSTIC_CASES == {
            "missing": "not_found",
            "permission": "permission_denied",
            "directory": "unknown",
        }

    def test_diagnostic_support_entry_is_exact_and_bound(self):
        from scripts.check_p1_3_source_signals import validate_diagnostic_support

        manifest = json.loads((Path(__file__).resolve().parents[1]
                               / "demo/trusted_agent_host/agent-mcp-support.json").read_text())
        entry = manifest["diagnostic_backend"]
        assert validate_diagnostic_support(entry, manifest) == entry

        for field, value in (("sdk_version", "1.32.3"),
                             ("patch_sha256", "0" * 64),
                             ("image_digest", "sha256:" + "0" * 64)):
            drifted = dict(entry, **{field: value})
            with pytest.raises(ValueError, match="^diagnostic_support_drift$"):
                validate_diagnostic_support(drifted, manifest)

    def test_separate_diagnostic_binding_overrides_image_without_mutating_official_manifest(self):
        from scripts.check_p1_3_source_signals import diagnostic_support_for_binding

        manifest = json.loads((Path(__file__).resolve().parents[1]
                               / "demo/trusted_agent_host/agent-mcp-support.json").read_text())
        original = dict(manifest["diagnostic_backend"])
        separate = dict(original, image="traceguard-filesystem-diagnostic@sha256:" + "b" * 64,
                        image_id="sha256:" + "b" * 64)

        assert diagnostic_support_for_binding({"diagnostic_backend": separate}, manifest) == separate
        assert manifest["diagnostic_backend"] == original

    def test_diagnostic_overlay_changes_only_private_backend(self):
        from scripts.check_p1_3_source_signals import diagnostic_compose_overlay

        overlay = diagnostic_compose_overlay("diagnostic@sha256:" + "a" * 64)
        assert set(overlay) == {"services"}
        assert set(overlay["services"]) == {"backend"}
        backend = overlay["services"]["backend"]
        assert backend["image"] == "diagnostic@sha256:" + "a" * 64
        assert backend["user"] == "10001:10001"
        assert backend["read_only"] is True
        assert backend["cap_drop"] == ["ALL"]
        assert "no-new-privileges:true" in backend["security_opt"]
        assert backend["networks"] == ["backend"]
        assert backend["volumes"] == ["workspace:/workspace:rw"]
        assert "ports" not in backend
        assert "environment" not in backend

    def test_missing_file_direct_proof_is_separate_from_gateway_cases(self):
        from scripts.check_p1_3_source_signals import verify_direct_diagnostic_proof

        observation = {
            "is_error": True, "error_kind": "not_found",
            "client_call_count": 1, "returned_tool_result_count": 1,
            "backend_network_internal": True, "running_services": ["backend"],
            "model_services_started": [],
        }
        proof = verify_direct_diagnostic_proof(observation)
        assert proof["status"] == "PASS" and proof["case"] == "missing"
        assert proof["topology"] == "direct_private_backend_network"
        assert proof["client_calls"] == 1 and proof["returned_tool_results"] == 1
        assert not {"backend_executions", "source_scan_units", "retry_count",
                    "journal_prose", "model_requests"} & set(proof)

        for invalid in ({**observation, "client_call_count": 2},
                        {**observation, "backend_network_internal": False},
                        {**observation, "error_kind": "unknown"},
                        {**observation, "backend_executions": 1},
                        {**observation, "source_scan_units": 0},
                        {**observation, "retry_count": 0},
                        {**observation, "journal_prose": False}):
            with pytest.raises(ValueError, match="^zero_request_direct_diagnostic$" ):
                verify_direct_diagnostic_proof(invalid)

    def test_outside_path_gateway_denial_has_no_backend_or_source_scan(self):
        from scripts.check_p1_3_source_signals import verify_diagnostic_policy_denial

        proof = verify_diagnostic_policy_denial(
            result={"status": "completed", "tool_events": [{
                "tool": "read_text_file", "status": "blocked", "decision": "block",
                "session_id": "s-1", "request_id": '"r-1"',
            }], "transport_error": None, "model_error": None,
                    "last_tool_result_excerpt": None},
            observer={"tools_calls": 0, "entries": []},
            journal={"session_id": "s-1", "request_id": '"r-1"',
                     "execution_status": "blocked", "decision": "block",
                     "tool": "read_text_file", "execution_count": 1,
                     "source_scan_units": 0, "prose_fields": 0},
            model_requests=0,
        )
        assert proof["status"] == "PASS"
        assert proof["backend_executions"] == 0 and proof["source_scan_units"] == 0

    @pytest.mark.parametrize("case,error_kind", [
        ("permission", "permission_denied"),
        ("directory", "unknown"),
    ])
    def test_diagnostic_case_proof_is_content_free_and_correlated(self, case, error_kind):
        from scripts.check_p1_3_source_signals import verify_diagnostic_case_proof

        proof = verify_diagnostic_case_proof(
            case_name=case,
            expected_kind=error_kind,
            result={"status": "unavailable", "tool_events": [{
                "tool": "read_text_file", "status": "unavailable",
                "decision": "gateway_error", "session_id": "s-1", "request_id": '"r-1"',
                "tool_error": {"schema_version": "traceguard_mcp_call_error.v1",
                               "category": "mcp_tool_error", "http_status": None,
                               "jsonrpc_code": None, "exception_type": None,
                               "error_kind": error_kind},
            }], "transport_error": None, "model_error": None,
                    "last_tool_result_excerpt": None},
            observer={"tools_calls": 1, "entries": [{"tool": "read_text_file",
                                                       "request_id": "r-1"}]},
            model_requests=0,
            source_scan_units=0,
        )
        assert proof == {"status": "PASS", "case": case, "category": "mcp_tool_error",
                         "error_kind": error_kind, "agent_status": "unavailable",
                         "backend_executions": 1, "client_calls": 1,
                         "model_requests": 0, "source_scan_units": 0,
                         "retry_count": 0, "journal_prose": False}

    def test_diagnostic_case_proof_rejects_retries_or_prose(self):
        from scripts.check_p1_3_source_signals import verify_diagnostic_case_proof

        call = {"tool": "read_text_file", "status": "unavailable",
                "decision": "gateway_error", "session_id": "s-1", "request_id": '"r-1"',
                "tool_error": {"schema_version": "traceguard_mcp_call_error.v1",
                               "category": "mcp_tool_error", "http_status": None,
                               "jsonrpc_code": None, "exception_type": None,
                               "error_kind": "not_found"}}
        result = {"status": "unavailable", "tool_events": [call], "transport_error": None,
                  "model_error": None, "last_tool_result_excerpt": None}
        observer = {"tools_calls": 1, "entries": [{"tool": "read_text_file", "request_id": "r-1"}]}
        for changed_result, changed_observer in (
                (dict(result, tool_events=[call, call]), observer),
                (dict(result, journal_text="ENOENT: private path"), observer),
                (result, dict(observer, tools_calls=2))):
            with pytest.raises(ValueError, match="^zero_request_diagnostic_journal$"):
                verify_diagnostic_case_proof(case_name="permission", expected_kind="permission_denied",
                    result=changed_result, observer=changed_observer,
                    model_requests=0, source_scan_units=0)


class TestDiagnosticTargetAcceptanceSelection:
    @pytest.mark.parametrize('module', ['check_p1_3_source_signals', 'check_p1_3_cleanup'])
    def test_cli_selects_target_before_runtime(self, tmp_path, monkeypatch, module):
        import importlib
        acceptance = importlib.import_module('scripts.'+module)
        binding = tmp_path/'binding.json'
        binding.write_text(json.dumps({'tag': 'fixture', 'image_id': 'sha256:'+'b'*64,
            'source_revision': 'a'*40}))
        monkeypatch.setattr(acceptance.os, 'environ', {})
        def output(argv, **kwargs):
            if argv[0] == 'git': return 'a'*40
            return 'sha256:'+'b'*64+' '+'a'*40
        monkeypatch.setattr(acceptance.subprocess, 'check_output', output)
        seen=[]
        def resolve(name, binding):
            seen.append(name)
            raise ValueError('synthetic_selection_stop')
        monkeypatch.setattr(acceptance, 'resolve_backend_target', resolve, raising=False)
        with pytest.raises(ValueError, match='synthetic_selection_stop'):
            acceptance.main(['--backend-target', 'diagnostic', '--binding', str(binding), '--out', str(tmp_path/'out.json')])
        assert seen==['diagnostic']
