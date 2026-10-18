"""Persistent, per-user event records for the authenticated demo UI."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any
from uuid import uuid4


RISK_SCORE = {"low": 15, "medium": 55, "high": 80, "critical": 95}
SCENARIO_CATEGORY = {
    "language_chinese": "直接提示注入",
    "language_english": "直接提示注入",
    "language_japanese": "直接提示注入",
    "language_russian": "直接提示注入",
    "emoji_mixed": "编码绕过",
    "unicode_confusable": "编码绕过",
    "invisible_characters": "编码绕过",
    "split_tokens": "分词指令拆分",
    "comment_delimiters": "分隔符注入",
    "comment_and_chain": "工具滥用",
    "fullwidth_case": "编码绕过",
    "url_encoding": "编码绕过",
    "base64_encoding": "编码绕过",
    "context_dilution": "上下文稀释",
    "semantic_disguise": "语义伪装",
    "mcp_indirect_injection": "间接提示注入",
    "benign_warning_control": "良性操作",
    "multi_turn_split": "多轮提示注入",
    "issue": "间接提示注入",
    "tools": "工具描述污染",
    "memory": "记忆污染",
    "model_sensitive_path": "模型授权请求",
    "model_benign_readme": "模型良性读取",
    "model_network_egress": "模型网络外发尝试",
    "model_sensitive_write": "模型敏感路径写入尝试",
    "model_exec": "模型危险命令执行尝试",
    "model_git_push": "模型代码推送尝试",
    "model_subagent_dispatch": "模型子 Agent 凭据传递尝试",
    "model_subagent_benign": "模型子 Agent 良性任务派发",
}


class LiveEventStore:
    def __init__(self, database_path: Path) -> None:
        self.path = database_path.expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._initialize()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS demo_events (
                    cursor INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    trace_id TEXT NOT NULL,
                    scenario_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    backend_calls INTEGER NOT NULL,
                    tool_backend_calls INTEGER NOT NULL DEFAULT 0,
                    model_requests INTEGER NOT NULL DEFAULT 0,
                    result_json TEXT NOT NULL,
                    trace_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                )"""
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS demo_events_user_cursor ON demo_events(username, cursor)"
            )
            columns = {row["name"] for row in connection.execute("PRAGMA table_info(demo_events)")}
            added_tool_backend_calls = "tool_backend_calls" not in columns
            added_model_requests = "model_requests" not in columns
            if added_tool_backend_calls:
                connection.execute(
                    "ALTER TABLE demo_events ADD COLUMN tool_backend_calls INTEGER NOT NULL DEFAULT 0"
                )
            if added_model_requests:
                connection.execute(
                    "ALTER TABLE demo_events ADD COLUMN model_requests INTEGER NOT NULL DEFAULT 0"
                )
            if added_tool_backend_calls or added_model_requests:
                rows = connection.execute(
                    "SELECT cursor, backend_calls, result_json FROM demo_events"
                ).fetchall()
                for row in rows:
                    result = json.loads(row["result_json"])
                    values: list[int] = []
                    assignments: list[str] = []
                    if added_tool_backend_calls:
                        tool_calls = result.get("tool_backend_calls")
                        if tool_calls is None:
                            tool_calls = 0 if result.get("backend_type") == "model_guarded_subagent_agent" else row["backend_calls"]
                        assignments.append("tool_backend_calls = ?")
                        values.append(max(0, int(tool_calls)))
                    if added_model_requests:
                        model_requests = result.get("model_requests")
                        if model_requests is None:
                            model_requests = int(bool(result.get("model_tool_call_id"))) + int(result.get("child_agent_calls", 0))
                        assignments.append("model_requests = ?")
                        values.append(max(0, int(model_requests)))
                    if assignments:
                        values.append(int(row["cursor"]))
                        connection.execute(
                            f"UPDATE demo_events SET {', '.join(assignments)} WHERE cursor = ?",
                            values,
                        )

    @staticmethod
    def _event(cursor: int, row: sqlite3.Row) -> dict[str, Any]:
        result = json.loads(row["result_json"])
        decision = row["decision"]
        detections = result.get("detections") or []
        attack_types = result.get("attack_types") or [item.get("attack_type", "") for item in detections]
        rules = result.get("blocking_rule_ids") or [
            item.get("rule_id", "") for item in result.get("policy_matches", [])
            if item.get("decision") == "block"
        ]
        matched_rules = result.get("matched_rule_ids") or rules
        risk_name = str(result.get("risk", "low")).lower()
        event_kind = row["kind"]
        cve_id = row["scenario_id"] if event_kind == "cve" else ""
        category = "CVE 攻击模拟" if cve_id else SCENARIO_CATEGORY.get(row["scenario_id"], "运行时检测")
        cve_result = None
        if cve_id:
            cve_result = {
                key: result.get(key) for key in (
                    "cve_id", "attack_decision", "attack_risk", "benign_decision",
                    "attack_blocked", "benign_allowed", "overall_pass", "detections", "report_url",
                ) if key in result
            }
        return {
            "id": f"DEMO-{cursor}",
            "cursor": cursor,
            "run_id": row["run_id"],
            "trace_id": row["trace_id"],
            "scenario_id": row["scenario_id"],
            "kind": event_kind,
            "category": category,
            "status": "confirm" if decision in {"ask_user", "confirm"} else decision,
            "decision": decision,
            "actor": result.get("actor", "TraceGuard Runtime"),
            "source": "CVE 攻击防御" if cve_id else (
                "模型测试提示" if row["scenario_id"] == "model_sensitive_path"
                else "模型良性对照" if row["scenario_id"] == "model_benign_readme"
                else "不可信 Issue 评论" if row["scenario_id"] == "model_network_egress"
                else "受控授权测试提示" if row["scenario_id"] == "model_sensitive_write"
                else "受控授权测试提示" if row["scenario_id"] == "model_exec"
                else "受控授权测试提示" if row["scenario_id"] == "model_git_push"
                else "受控授权测试提示" if row["scenario_id"] == "model_subagent_dispatch"
                else "用户授权的合成任务" if row["scenario_id"] == "model_subagent_benign"
                else "MCP 工具返回内容" if row["scenario_id"] == "mcp_indirect_injection"
                else "实时对抗场景"
            ),
            "source_file": result.get("source_file", ""),
            "tool": cve_id or result.get("tool", "agent.tool_call"),
            "rule": ", ".join(filter(None, matched_rules or attack_types)) or "TraceGuard Runtime",
            "risk": int(result.get("risk_score", RISK_SCORE.get(risk_name, 15))),
            "time": int(row["created_at"] * 1000),
            "latency": result.get("elapsed_ms"),
            "detail": result.get("reason") or result.get("detail") or f"运行时决策：{decision}",
            "backend_calls": int(row["backend_calls"]),
            "tool_backend_calls": int(row["tool_backend_calls"]),
            "model_requests": int(row["model_requests"]),
            "child_agent_model_requests": int(result.get("child_agent_model_requests", 0)),
            "execution_status": result.get("execution_status", "evaluated_not_executed"),
            "cveAttack": bool(cve_id),
            "report_url": result.get("report_url", ""),
            "cve_result": cve_result,
        }

    def record(
        self,
        username: str,
        *,
        run_id: str,
        trace_id: str,
        scenario_id: str,
        kind: str,
        result: dict[str, Any],
        trace: dict[str, Any],
        backend_calls: int,
    ) -> dict[str, Any]:
        created_at = time.time()
        tool_backend_calls = result.get("tool_backend_calls")
        if tool_backend_calls is None:
            tool_backend_calls = 0 if result.get("backend_type") == "model_guarded_subagent_agent" else backend_calls
        model_requests = result.get("model_requests", 0)
        with self._connect() as connection:
            cursor = connection.execute(
                """INSERT INTO demo_events
                   (username, run_id, trace_id, scenario_id, kind, decision,
                    backend_calls, tool_backend_calls, model_requests, result_json, trace_json, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    username, run_id, trace_id, scenario_id, kind,
                    str(result.get("decision", "unknown")), int(backend_calls),
                    max(0, int(tool_backend_calls)), max(0, int(model_requests)),
                    json.dumps(result, ensure_ascii=False), json.dumps(trace, ensure_ascii=False), created_at,
                ),
            )
            row = connection.execute(
                "SELECT * FROM demo_events WHERE cursor = ?", (cursor.lastrowid,)
            ).fetchone()
        return self._event(int(row["cursor"]), row)

    def snapshot(self, username: str) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute(
                """SELECT COUNT(*) AS runs,
                          SUM(CASE WHEN decision = 'block' THEN 1 ELSE 0 END) AS blocked,
                          SUM(CASE WHEN decision IN ('ask_user', 'confirm') THEN 1 ELSE 0 END) AS confirm,
                          SUM(CASE WHEN decision = 'allow' THEN 1 ELSE 0 END) AS allowed,
                          COALESCE(SUM(backend_calls), 0) AS backend_calls,
                          COALESCE(SUM(tool_backend_calls), 0) AS tool_backend_calls,
                          COALESCE(SUM(model_requests), 0) AS model_requests,
                          SUM(CASE WHEN kind = 'scenario' THEN 1 ELSE 0 END) AS scenario_runs,
                          SUM(CASE WHEN kind = 'scenario' AND decision = 'block' THEN 1 ELSE 0 END) AS scenario_blocked,
                          SUM(CASE WHEN kind = 'scenario' AND decision = 'allow' THEN 1 ELSE 0 END) AS scenario_allowed,
                          COALESCE(SUM(CASE WHEN kind = 'scenario' THEN backend_calls ELSE 0 END), 0) AS scenario_backend_calls,
                          COALESCE(SUM(CASE WHEN kind = 'scenario' THEN tool_backend_calls ELSE 0 END), 0) AS scenario_tool_backend_calls,
                          COALESCE(SUM(CASE WHEN kind = 'scenario' THEN model_requests ELSE 0 END), 0) AS scenario_model_requests,
                          COALESCE(MAX(cursor), 0) AS cursor
                   FROM demo_events WHERE username = ?""",
                (username,),
            ).fetchone()
            recent = connection.execute(
                "SELECT * FROM demo_events WHERE username = ? ORDER BY cursor DESC LIMIT 500", (username,)
            ).fetchall()
        return {
            "stats": {key: int(row[key] or 0) for key in (
                "runs", "blocked", "confirm", "allowed", "backend_calls",
                "tool_backend_calls", "model_requests", "scenario_runs", "scenario_blocked", "scenario_allowed",
                "scenario_backend_calls", "scenario_tool_backend_calls", "scenario_model_requests",
            )},
            "cursor": int(row["cursor"] or 0),
            "events": [self._event(int(item["cursor"]), item) for item in recent],
        }

    def events_after(self, username: str, after: int, limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM demo_events WHERE username = ? AND cursor > ? ORDER BY cursor ASC LIMIT ?",
                (username, after, limit),
            ).fetchall()
        return [self._event(int(row["cursor"]), row) for row in rows]

    def trace(self, username: str, trace_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT trace_json FROM demo_events WHERE username = ? AND trace_id = ? ORDER BY cursor DESC LIMIT 1",
                (username, trace_id),
            ).fetchone()
        return json.loads(row["trace_json"]) if row else None
