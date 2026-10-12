from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from traceguard.audit_redaction import redact_audit


def export_soc_events(trace: dict[str, Any], path: str | Path) -> dict[str, Any]:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    events = build_soc_events(trace)
    with path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, ensure_ascii=False) + "\n")
    return {"path": str(path), "event_count": len(events)}


def build_soc_events(trace: dict[str, Any]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for node in trace.get("nodes", []):
        payload = node.get("payload", {})
        event_type = str(node.get("type", ""))
        if event_type not in {"decision", "detection", "policy_match", "taint_update", "active_taint"}:
            continue
        events.append(
            {
                "trace_id": node.get("trace_id", ""),
                "event_type": event_type,
                "timestamp": node.get("timestamp", 0),
                "decision": payload.get("decision", ""),
                "risk": payload.get("risk", ""),
                "source": payload.get("source_id", ""),
                "rule_id": payload.get("rule_id", ""),
                "attack_type": payload.get("attack_type", ""),
                "reason": payload.get("reason", ""),
                "payload": payload,
            }
        )
    return redact_audit(events)
