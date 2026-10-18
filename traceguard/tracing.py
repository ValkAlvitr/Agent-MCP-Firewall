from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from uuid import uuid4

from traceguard.audit_redaction import redact_audit
from traceguard.models import TraceEvent


class TraceRecorder:
    def __init__(self, audit_store: Any | None = None, session_id: str | None = None) -> None:
        self.events: list[TraceEvent] = []
        self.event_keys: list[str | None] = []
        self.explicit_edges: list[dict[str, str]] = []
        self.audit_store = audit_store
        self.session_id = session_id
        self.recorder_id = uuid4().hex
        self._persisted_edge_count = 0

    def add(self, event_type: str, trace_id: str, payload: dict[str, Any], *, event_key: str | None = None) -> str:
        event = TraceEvent(event_type=event_type, trace_id=trace_id, payload=redact_audit(payload))
        self.events.append(event)
        self.event_keys.append(event_key)
        node_id = self._node_id(trace_id, len(self.events) - 1)
        if self.audit_store is not None and self.session_id is not None:
            stored_payload = dict(event.payload)
            stored_payload["_traceguard_node_id"] = node_id
            if event_key:
                stored_payload["_traceguard_event_key"] = event_key
            self.audit_store.add_event(
                self.session_id,
                TraceEvent(event_type=event.event_type, trace_id=trace_id, payload=stored_payload, timestamp=event.timestamp),
            )
        return node_id

    def add_edge(self, from_node: str, to_node: str, *, edge_type: str = "provenance") -> None:
        self.explicit_edges.append({"from": from_node, "to": to_node, "type": edge_type})

    def persist_pending_edges(self, trace_id: str = "") -> None:
        if self.audit_store is None or self.session_id is None:
            return
        pending = self.explicit_edges[self._persisted_edge_count:]
        if not pending:
            return
        self.audit_store.add_event(
            self.session_id,
            TraceEvent(
                event_type="trace_edges",
                trace_id=trace_id or (self.events[-1].trace_id if self.events else ""),
                payload={"edges": pending},
            ),
        )
        self._persisted_edge_count = len(self.explicit_edges)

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
        return f"{trace_id}:{self.recorder_id}:{index}"


def merge_trace_fragments(fragments: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    nodes_by_id: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str, str], dict[str, str]] = {}
    node_by_key: dict[str, str] = {}
    for fragment in fragments:
        for node in fragment.get("nodes", []):
            if not isinstance(node, Mapping) or not isinstance(node.get("id"), str):
                continue
            node = dict(node)
            node_id = node["id"]
            nodes_by_id.setdefault(node_id, node)
            if isinstance(node.get("key"), str):
                node_by_key[node["key"]] = node_id
    for fragment in fragments:
        for edge in fragment.get("edges", []):
            if not isinstance(edge, Mapping):
                continue
            edge = dict(edge)
            source = node_by_key.get(str(edge.get("from", "")), str(edge.get("from", "")))
            target = node_by_key.get(str(edge.get("to", "")), str(edge.get("to", "")))
            edge_type = str(edge.get("type", "provenance"))
            edges[(source, target, edge_type)] = {"from": source, "to": target, "type": edge_type}

    nodes = list(nodes_by_id.values())
    for node in nodes:
        if node.get("type") != "cross_process_correlation":
            continue
        payload = node.get("payload", {})
        parent_run = str(payload.get("parent_run_id", ""))
        parent_call = str(payload.get("parent_call_id", ""))
        if not parent_call:
            continue
        parent_key = f"{node.get('trace_id', '')}:tool_call:{parent_call}"
        parent_node_id = node_by_key.get(parent_key)
        if not parent_node_id:
            continue
        parent_node = nodes_by_id[parent_node_id]
        parent_trace_nodes = [item for item in nodes if item.get("trace_id") == parent_node.get("trace_id")]
        run_ids = {
            str(item.get("payload", {}).get("run_id", ""))
            for item in parent_trace_nodes if item.get("type") == "config_provenance"
        }
        if parent_run and run_ids and parent_run not in run_ids:
            continue
        edges[(parent_node_id, node["id"], "agent_delegation")] = {
            "from": parent_node_id,
            "to": node["id"],
            "type": "agent_delegation",
        }
    valid_edges = [
        edge for edge in edges.values()
        if edge["from"] in nodes_by_id and edge["to"] in nodes_by_id
    ]
    return {"nodes": nodes, "edges": valid_edges}
