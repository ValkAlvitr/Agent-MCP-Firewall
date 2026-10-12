"""Offline, backed-up migration of local historical audit data.

Run with ``python3 -m traceguard.audit_cleanup --help``. No credentials or
payload fragments are included in the migration manifest or error messages.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import sqlite3
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from html.parser import HTMLParser
from uuid import uuid4

from traceguard.audit_redaction import redact_audit


def _write_text(path: Path, text: str) -> None:
    """Same-directory atomic replacement for offline maintenance.

    Unlike evidence publication, this migration already has a separate durable
    backup and does not require Linux renameat2 support on mounted filesystems.
    Run with writers stopped; this is not an adversarial publication primitive.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise ValueError("symlink_not_supported")
    fd, temporary = tempfile.mkstemp(prefix=".audit-cleanup-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

# Deliberately exclude operational configuration, users and auth session tokens.
_COLUMNS = {
    "trace_events": ("payload_json",),
    "sessions": ("user_request", "metadata_json"),
    "pending_approvals": ("request_json", "guard_response_json", "decision_note"),
    "auth_events": ("detail_json",),
    "scenario_results": ("result_json",),
}
_PRE = re.compile(r"(<pre\b[^>]*>)(.*?)(</pre\s*>)", re.I | re.S)


class _HTMLTextRedactor(HTMLParser):
    """Replace visible text by offsets while leaving markup byte-for-byte intact."""
    def __init__(self, document: str):
        super().__init__(convert_charrefs=False)
        self.document = document
        self.lines = [0]
        self.lines.extend(match.end() for match in re.finditer("\n", document))
        self.opaque = 0
        self.edits = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "pre"}:
            self.opaque += 1

    def handle_endtag(self, tag):
        if tag in {"script", "style", "pre"}:
            self.opaque = max(0, self.opaque - 1)

    def handle_data(self, data):
        if self.opaque:
            return
        safe = redact_audit(data)
        if safe != data:
            line, column = self.getpos()
            start = self.lines[line - 1] + column
            self.edits.append((start, start + len(data), html.escape(safe)))

    def cleaned(self):
        self.feed(self.document)
        result = self.document
        for start, end, replacement in reversed(self.edits):
            result = result[:start] + replacement + result[end:]
        return result


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_path(root: Path, path: Path) -> Path:
    relative = path.relative_to(root)
    current = root
    for part in relative.parts:
        current /= part
        if current.is_symlink():
            raise ValueError("symlink_not_supported")
    if not path.is_file():
        raise ValueError("not_regular_file")
    return relative


def _backup(path: Path, root: Path, backup_root: Path) -> None:
    relative = _safe_path(root, path)
    target = backup_root / relative
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with target.open("xb") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(path.read_bytes())
        handle.flush()
        os.fsync(handle.fileno())


def sanitize_artifact(path: Path) -> tuple[bytes, bool]:
    original = path.read_bytes()
    text = original.decode("utf-8")
    if path.suffix == ".json":
        value = json.loads(text)
        safe = redact_audit(value)
        return ((json.dumps(safe, ensure_ascii=False, indent=2) + "\n").encode()
                if safe != value else original), safe != value
    if path.suffix == ".jsonl":
        values = [json.loads(line) for line in text.splitlines() if line.strip()]
        safe = redact_audit(values)
        return (("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in safe)).encode()
                if safe != values else original), safe != values
    if path.suffix == ".html":
        # Existing reports render audit payloads as escaped JSON in pre blocks.
        # Do not run credential regexes on HTML attributes, scripts, or markup.
        def clean_pre(match):
            source = html.unescape(match[2])
            try:
                value = json.loads(source)
            except ValueError:
                safe = redact_audit(source)
            else:
                cleaned = redact_audit(value)
                if cleaned == value:
                    return match[0]
                safe = json.dumps(cleaned, ensure_ascii=False, indent=2)
            if safe == source:
                return match[0]
            return match[1] + html.escape(safe) + match[3]

        cleaned = _HTMLTextRedactor(_PRE.sub(clean_pre, text)).cleaned()
        return cleaned.encode(), cleaned != text
    raise ValueError("unsupported_artifact")


def clean_database(path: Path, *, root: Path, backup_root: Path | None) -> dict:
    """Clean known audit columns transactionally; refuse WAL/live writers.

    A rollback-journal database under BEGIN IMMEDIATE can be snapshotted before
    the first UPDATE without copying an inconsistent WAL. VACUUM subsequently
    removes obsolete payloads from free pages. Backups remain sensitive.
    """
    relative = _safe_path(root, path)
    apply = backup_root is not None
    connection = sqlite3.connect(path.as_uri() + ("?mode=rw" if apply else "?mode=ro"), uri=True, timeout=0)
    result = {"path": str(relative), "kind": "sqlite", "changed_rows": 0, "changed_cells": 0}
    try:
        if connection.execute("PRAGMA journal_mode").fetchone()[0] != "delete":
            raise ValueError("requires_offline_delete_journal")
        if apply:
            connection.execute("PRAGMA secure_delete=ON")
            connection.execute("BEGIN IMMEDIATE")
        else:
            connection.execute("BEGIN")
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        updates = []
        for table, candidates in _COLUMNS.items():
            if table not in tables:
                continue
            columns = {row[1] for row in connection.execute(f'PRAGMA table_info("{table}")')}
            selected = [name for name in candidates if name in columns]
            if not selected:
                continue
            query = ','.join(['rowid'] + [f'"{name}"' for name in selected])
            for row in connection.execute(f'SELECT {query} FROM "{table}"'):
                values = {
                    column: json.loads(value) if column.endswith("_json") and value is not None else value
                    for column, value in zip(selected, row[1:])
                }
                safe = redact_audit(values)
                changed = [column for column in selected if safe[column] != values[column]]
                if changed:
                    result["changed_rows"] += 1
                    result["changed_cells"] += len(changed)
                    serialized = [json.dumps(safe[c], ensure_ascii=False) if c.endswith("_json") else safe[c] for c in changed]
                    assignments = ','.join(f'"{column}"=?' for column in changed)
                    updates.append((f'UPDATE "{table}" SET {assignments} WHERE rowid=?', (*serialized, row[0])))
        # Pending outbox jobs carry a hash of events. Altering only the events
        # would break validation; handle them as an explicit supported schema.
        if "worker_jobs" in tables:
            for rowid, payload in connection.execute("SELECT rowid,payload FROM worker_jobs WHERE job_type='gateway_trace_expand'"):
                value = json.loads(payload)
                if not isinstance(value.get("events"), list):
                    raise ValueError("invalid_outbox_schema")
                safe = redact_audit(value)
                if safe != value:
                    encoded = json.dumps(safe["events"], sort_keys=True, separators=(",", ":")).encode()
                    safe["event_sha256"] = digest(encoded)
                    updates.append(("UPDATE worker_jobs SET payload=? WHERE rowid=?", (json.dumps(safe), rowid)))
                    result["changed_rows"] += 1
                    result["changed_cells"] += 1
        result["before_sha256"] = digest(path.read_bytes())
        if apply and updates:
            _backup(path, root, backup_root)
            for query, params in updates:
                connection.execute(query, params)
            connection.commit()
            connection.execute("VACUUM")
            if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("integrity_check_failed")
            result["status"] = "cleaned"
        else:
            connection.rollback()
            result["status"] = "needs_redaction" if updates else "unchanged"
        result["after_sha256"] = digest(path.read_bytes())
        return result
    finally:
        connection.close()


def run(root: Path, *, backup_parent: Path | None = None) -> dict:
    root = root.resolve(strict=True)
    backup_root = None
    if backup_parent is not None:
        backup_parent = backup_parent.expanduser().resolve()
        if backup_parent == root or root in backup_parent.parents:
            raise ValueError("backup_must_be_outside_repository")
        backup_parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if stat.S_IMODE(backup_parent.stat().st_mode) & 0o077:
            raise ValueError("backup_directory_must_be_private")
        backup_root = backup_parent / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:8])
        backup_root.mkdir(mode=0o700)
    result = {"schema_version": "audit_cleanup.v1", "mode": "apply" if backup_root else "scan",
              "backup_directory": str(backup_root) if backup_root else None,
              "historical_qualification_validated": False, "files": []}
    databases = [root / "traceguard.db", *sorted((root / "data").glob("*.db"))]
    artifacts = sorted((root / "reports").rglob("*"))
    for path in [*databases, *artifacts]:
        if not path.is_file():
            continue
        relative = str(path.relative_to(root))
        if path.suffix not in {".db", ".json", ".jsonl", ".html"}:
            continue
        if path.name == "audit-cleanup.json":
            continue
        # Frozen releases retain original hashes. Report explicitly as excluded.
        if any((parent / "MANIFEST.json").exists() for parent in path.parents if parent != root and root in parent.parents):
            result["files"].append({"path": relative, "status": "frozen_archive_excluded"})
            continue
        try:
            _safe_path(root, path)
            if path.suffix == ".db":
                entry = clean_database(path, root=root, backup_root=backup_root)
            else:
                before = path.read_bytes()
                after, changed = sanitize_artifact(path)
                entry = {"path": relative, "kind": path.suffix[1:], "before_sha256": digest(before),
                         "after_sha256": digest(after), "status": "needs_redaction" if changed else "unchanged"}
                if changed and backup_root is not None:
                    _backup(path, root, backup_root)
                    if path.read_bytes() != before:
                        raise ValueError("source_changed_during_cleanup")
                    _write_text(path, after.decode())
                    entry["status"] = "cleaned"
            result["files"].append(entry)
        except Exception as error:
            # Neither str(error) nor database/parser diagnostics are safe here.
            result["files"].append({"path": relative, "status": "error", "error_type": type(error).__name__})
    result["remaining_scope"] = ["frozen_release_archives", "evidence_datasets", "dist_archives",
                                 "logs", "html_attributes_and_scripts", "external_postgresql", "git_history", "backups"]
    if backup_root is not None:
        _write_text(backup_root / "manifest.json", json.dumps(result, indent=2) + "\n")
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--apply", action="store_true", help="modify supported local audit data after private backup")
    parser.add_argument("--backup-dir", type=Path, help="private backup parent outside the repository; required with --apply")
    parser.add_argument("--out", type=Path, help="write a manifest containing paths/counts/hashes only")
    args = parser.parse_args(argv)
    if args.apply and args.backup_dir is None:
        parser.error("--apply requires --backup-dir")
    try:
        result = run(args.root, backup_parent=args.backup_dir if args.apply else None)
        if args.out:
            _write_text(args.out, json.dumps(result, indent=2) + "\n")
        counts = {}
        for entry in result["files"]:
            counts[entry["status"]] = counts.get(entry["status"], 0) + 1
        print(json.dumps({"mode": result["mode"], "counts": counts, "backup_directory": result["backup_directory"]}))
        return 1 if counts.get("error") else 0
    except Exception as error:
        print(json.dumps({"status": "error", "error_type": type(error).__name__}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
