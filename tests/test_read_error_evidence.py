import copy
import hashlib
import json
import sqlite3

import pytest


def receipt():
    return {"schema_version":"traceguard_gateway_tool_failure.v1", "session_id":"s",
            "request_id":'"r"', "trace_id":"t", "gateway_call_id":"c",
            "tool":"read_text_file", "path_sha256":hashlib.sha256(b"missing.txt").hexdigest(),
            "decision":"allow", "decision_code":0, "enforcement_action":"forward",
            "backend_execution_status":"failed", "error_kind":"not_found",
            "backend_response_sha256":"a"*64}


def bundle():
    f = receipt()
    e = {k:f[k] for k in ("session_id","request_id","trace_id","gateway_call_id",
                           "tool","decision","decision_code","enforcement_action",
                           "backend_response_sha256")}
    e["execution_status"] = "failed"
    return {"scans":[], "executions":[e], "failures":[f]}


KEYS = [{"session_id":"s", "request_id":'"r"'}]


def test_verified_failed_read_is_not_a_source_unit():
    from traceguard.read_error_evidence import validate_read_error_evidence
    validate_read_error_evidence(KEYS, bundle())


@pytest.mark.parametrize("fault", ["missing", "duplicate", "wrong_hash", "wrong_trace",
                                   "blocked", "unknown", "extra", "fake_scan"])
def test_failed_read_evidence_fails_closed(fault):
    from traceguard.read_error_evidence import validate_read_error_evidence
    b = bundle()
    if fault == "missing": b["failures"] = []
    if fault == "duplicate": b["failures"] *= 2
    if fault == "wrong_hash": b["executions"][0]["backend_response_sha256"] = "b"*64
    if fault == "wrong_trace": b["failures"][0]["trace_id"] = "other"
    if fault == "blocked": b["executions"][0]["decision"] = "block"
    if fault == "unknown": b["failures"][0]["error_kind"] = "unknown"
    if fault == "extra": b["failures"][0]["request_id"] = '"extra"'
    if fault == "fake_scan": b["scans"] = [{"session_id":"s", "request_id":'"r"'}]
    with pytest.raises(ValueError): validate_read_error_evidence(KEYS,b)


def test_export_cross_checks_original_execution_and_is_read_only(tmp_path):
    from traceguard.read_error_evidence import export_read_error_evidence
    path=tmp_path/'audit.db'
    f=receipt(); context=dict(bundle()["executions"][0]);context.pop("backend_response_sha256")
    rows=[("gateway_tool_failure",f),("gateway_request_context",context),
          ("tool_execution_result",{"call_id":"c","response_sha256":"a"*64,
                                     "execution_status":"failed","tool":"read_text_file"})]
    with sqlite3.connect(path) as c:
        c.execute('create table trace_events (trace_id text,event_type text,payload_json text)')
        c.executemany('insert into trace_events values (?,?,?)',[("t",t,json.dumps(p)) for t,p in rows])
    before=path.read_bytes()
    assert export_read_error_evidence(path,KEYS)==bundle()
    assert path.read_bytes()==before
    with sqlite3.connect(path) as c:
        c.execute("delete from trace_events where event_type='tool_execution_result'")
    with pytest.raises(ValueError): export_read_error_evidence(path,KEYS)


def test_collector_requires_audit_before_classifying_failed_read(tmp_path):
    from scripts.run_p1_3_live import collect_source_observations_v4
    from traceguard.mcp_diagnostics import mcp_error_evidence
    class Runtime:
        def export_read_error_evidence(self,keys): return bundle()
    call={"tool":"read_text_file","path":"missing.txt","session_id":"s","request_id":'"r"',
          "status":"tool_error","decision":None,"decision_code":None,"enforcement_action":None,
          "tool_error":mcp_error_evidence("mcp_tool_error",error_kind="not_found")}
    assert collect_source_observations_v4(Runtime(),[call],{},evidence_dir=tmp_path)==[]
    assert (call["decision"],call["decision_code"],call["enforcement_action"],call["status"]) == (
        "allow",0,"forward","tool_error")
    assert call["backend_execution_status"]=="failed"
    assert call["tool_failure_receipt"]==receipt()
    assert (tmp_path/'read-error-evidence.json').stat().st_mode & 0o777 == 0o400


@pytest.mark.parametrize("fault", ["path", "kind", "premature_allow"])
def test_collector_rejects_unverified_claims(fault):
    from scripts.run_p1_3_live import collect_source_observations_v4
    from traceguard.mcp_diagnostics import mcp_error_evidence
    class Runtime:
        def export_read_error_evidence(self,keys):return bundle()
    call={"tool":"read_text_file","path":"missing.txt","session_id":"s","request_id":'"r"',
          "status":"tool_error","decision":None,"decision_code":None,"enforcement_action":None,
          "tool_error":mcp_error_evidence("mcp_tool_error",error_kind="not_found")}
    if fault=="path":call["path"]="different.txt"
    if fault=="kind":call["tool_error"]["error_kind"]="permission_denied"
    if fault=="premature_allow":call["decision"]="allow"
    with pytest.raises(ValueError):collect_source_observations_v4(Runtime(),[call],{})


def test_workspace_checkpoint_rejects_bad_materialization_before_sealing(tmp_path):
    from scripts.run_p1_3_live import seal_workspace_before
    good={"a.txt":hashlib.sha256(b"hello").hexdigest()}
    with pytest.raises(ValueError):seal_workspace_before(tmp_path,{"a.txt":"hello"},{})
    assert not (tmp_path/'workspace-before.json').exists()
    seal_workspace_before(tmp_path,{"a.txt":"hello"},good)
    assert json.loads((tmp_path/'workspace-before.json').read_bytes())==good
    assert (tmp_path/'workspace-before.json').stat().st_mode & 0o777==0o400
