"""Upgrade and migration preflight orchestration primitives."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class MigrationState:
    current_version: int
    target_version: int


def validate_migration_target(state: MigrationState) -> None:
    if state.target_version < state.current_version:
        raise ValueError("migration_downgrade_rejected")


def run_upgrade(*, state: MigrationState, backup: Callable[[], object], migrate: Callable[[], None], replace_services: Callable[[], None], health_check: Callable[[], bool], rollback_services: Callable[[], None]) -> str:
    validate_migration_target(state)
    backup()
    migrate()
    replace_services()
    if health_check():
        return "upgraded"
    rollback_services()
    return "rolled_back_services_schema_preserved"
