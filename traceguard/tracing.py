from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from traceguard.audit_redaction import redact_audit
from traceguard.models import TraceEvent


class TraceRecorder:
    def __init__(self, audit_store: Any | None = None, session_id: str | None = None) -> None:
        self.events: list[TraceEvent] = []
        self.event_keys: list[str | None] = []
        self.explicit_edges: list[dict[str, str]] = []
        self.audit_store = audit_store
        self.session_id = session_id

    def add(self, event_type: str, trace_id: str, payload: dict[str, Any], *, event_key: str | None = None) -> str:
        event = TraceEvent(event_type=event_type, trace_id=trace_id, payload=redact_audit(payload))
        self.events.append(event)
        self.event_keys.append(event_key)
        if self.audit_store is not None and self.session_id is not None:
            self.audit_store.add_event(self.session_id, event)
        return self._node_id(trace_id, len(self.events) - 1)

    def add_edge(self, from_node: str, to_node: str, *, edge_type: str = "provenance") -> None:
        self.explicit_edges.append({"from": from_node, "to": to_node, "type": edge_type})

    def to_dict(self) -> dict[str, Any]:
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, str]] = []
        previous_by_trace: dict[str, str] = {}
        node_by_key: dict[str, str] = {}
        for index, event in enumerate(self.events):
            node_id = self._node_id(event.trace_id, index)
            node = {
                "id": node_id,
                "trace_id": event.trace_id,
                "type": event.event_type,
                "timestamp": event.timestamp,
                "payload": event.payload,
            }
            event_key = self.event_keys[index] if index < len(self.event_keys) else None
            if event_key:
                node["key"] = event_key
                node_by_key[event_key] = node_id
            nodes.append(node)
            previous = previous_by_trace.get(event.trace_id)
            if previous:
                edges.append({"from": previous, "to": node_id, "type": "sequence"})
            previous_by_trace[event.trace_id] = node_id
        edges.extend(
            {
                "from": node_by_key.get(edge["from"], edge["from"]),
                "to": node_by_key.get(edge["to"], edge["to"]),
                "type": edge.get("type", "provenance"),
            }
            for edge in self.explicit_edges
        )
        return {"nodes": nodes, "edges": edges}

    def write_json(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")

    def _node_id(self, trace_id: str, index: int) -> str:
        return f"{trace_id}:{index}"
