"""Durable Worker handlers for side-effecting integrations."""

from __future__ import annotations

from typing import Callable

from traceguard.soc_connector import DeliveryResponse, deliver_with_ledger


def build_soc_delivery_handler(*, store, secret_for_connector: Callable[[str], str], sender: Callable[[bytes, str, str], DeliveryResponse], max_attempts: int = 3):
    """Build a handler whose credentials remain process-local."""
    def handle(job: dict) -> None:
        payload = dict(job.get("payload") or {})
        connector_id = str(payload.get("connector_id", ""))
        event = payload.get("event")
        if not connector_id or not isinstance(event, dict):
            raise ValueError("invalid_soc_job")
        result = deliver_with_ledger(
            store=store,
            connector_id=connector_id,
            event=event,
            secret=secret_for_connector(connector_id),
            sender=sender,
            max_attempts=max_attempts,
        )
        if result.status == "dead_letter":
            raise RuntimeError("soc_delivery_dead_letter")
    return handle


def build_qdrant_reconciliation_handler(*, store, reconcile: Callable[[dict], dict]):
    """Build a handler that requires a pending, sealed recovery ledger."""
    def handle(job: dict) -> None:
        payload = dict(job.get("payload") or {})
        migration_id = str(payload.get("migration_id", ""))
        ledger = store.get_qdrant_recovery_ledger(migration_id)
        if ledger is None or ledger.get("state") in {"quarantined", "restored", "deleted", "failed_closed"}:
            raise ValueError("qdrant_recovery_not_pending")
        changes = reconcile(dict(ledger))
        if not isinstance(changes, dict):
            raise ValueError("invalid_qdrant_reconciliation")
        store.update_qdrant_recovery_ledger(migration_id, **changes)
    return handle
