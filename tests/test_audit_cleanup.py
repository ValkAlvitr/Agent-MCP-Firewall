import hashlib
import html
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from traceguard.audit_cleanup import run, sanitize_artifact


class AuditCleanupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "repo"
        self.root.mkdir()
        (self.root / "reports").mkdir()
        (self.root / "data").mkdir()
        self.backups = Path(self.tmp.name) / "private-backups"

    def database(self, *, invalid=False):
        path = self.root / "data" / "test.db"
        connection = sqlite3.connect(path)
        connection.executescript('''
            CREATE TABLE trace_events (id INTEGER PRIMARY KEY, payload_json TEXT);
            CREATE TABLE mcp_servers (id INTEGER PRIMARY KEY, env TEXT);
            CREATE TABLE worker_jobs (id INTEGER PRIMARY KEY, job_type TEXT, payload TEXT);
        ''')
        payload = {"headers": {"Authorization": "Bearer synthetic-history-secret"}, "plan_step": "private plan", "decision": "allow"}
        connection.execute("INSERT INTO trace_events VALUES (1, ?)", (json.dumps(payload),))
        if invalid:
            connection.execute("INSERT INTO trace_events VALUES (2, ?)", ('{"secret":broken',))
        connection.execute("INSERT INTO mcp_servers VALUES (1, ?)", ("operational-secret",))
        job = {"events": [{"payload": payload}], "event_sha256": "old-hash"}
        connection.execute("INSERT INTO worker_jobs VALUES (1, 'gateway_trace_expand', ?)", (json.dumps(job),))
        connection.commit()
        connection.close()
        return path

    def test_scan_apply_backup_integrity_and_idempotence(self):
        path = self.database()
        before = path.read_bytes()
        scan = run(self.root)
        self.assertEqual(scan["files"][0]["status"], "needs_redaction")
        self.assertEqual(path.read_bytes(), before)
        applied = run(self.root, backup_parent=self.backups)
        self.assertEqual(applied["files"][0]["status"], "cleaned")
        backup = Path(applied["backup_directory"])
        self.assertEqual((backup / "data/test.db").read_bytes(), before)
        self.assertEqual((backup / "data/test.db").stat().st_mode & 0o777, 0o600)
        self.assertNotIn("synthetic-history-secret", json.dumps(applied))
        self.assertNotIn(b"synthetic-history-secret", path.read_bytes())
        connection = sqlite3.connect(path)
        self.addCleanup(connection.close)
        self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
        self.assertEqual(connection.execute("SELECT env FROM mcp_servers").fetchone()[0], "operational-secret")
        job = json.loads(connection.execute("SELECT payload FROM worker_jobs").fetchone()[0])
        expected = hashlib.sha256(json.dumps(job["events"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        self.assertEqual(job["event_sha256"], expected)
        self.assertTrue(all(row["status"] == "unchanged" for row in run(self.root)["files"]))

    def test_bad_json_causes_no_partial_database_changes_or_secret_error(self):
        path = self.database(invalid=True)
        before = path.read_bytes()
        result = run(self.root, backup_parent=self.backups)
        self.assertEqual(result["files"][0]["status"], "error")
        self.assertEqual(path.read_bytes(), before)
        self.assertNotIn("synthetic-history-secret", json.dumps(result))

    def test_reports_html_and_frozen_archive(self):
        payload = {"agent_plan": "private plan", "headers": {"Authorization": "Bearer synthetic-report-secret"}, "decision": "block"}
        report = self.root / "reports" / "trace.json"
        report.write_text(json.dumps(payload))
        page = self.root / "reports" / "report.html"
        page.write_text('<html><pre>' + html.escape(json.dumps(payload)) + '</pre><p>password=synthetic-visible-secret</p><script>const preserved = true;</script></html>')
        frozen = self.root / "reports" / "frozen"
        frozen.mkdir()
        (frozen / "MANIFEST.json").write_text('{}')
        (frozen / "trace.json").write_text(json.dumps(payload))
        result = run(self.root, backup_parent=self.backups)
        self.assertNotIn("synthetic-report-secret", report.read_text())
        self.assertNotIn("private plan", page.read_text())
        self.assertNotIn("synthetic-visible-secret", page.read_text())
        self.assertIn('const preserved = true;', page.read_text())
        self.assertIn("synthetic-report-secret", (frozen / "trace.json").read_text())
        self.assertEqual(sum(row["status"] == "frozen_archive_excluded" for row in result["files"]), 2)
        self.assertFalse(sanitize_artifact(page)[1])

    def test_refuses_symlink_and_repository_backup(self):
        external = Path(self.tmp.name) / "outside.json"
        external.write_text('{"password":"synthetic"}')
        (self.root / "reports" / "link.json").symlink_to(external)
        result = run(self.root, backup_parent=self.backups)
        self.assertEqual(result["files"][0]["status"], "error")
        self.assertEqual(external.read_text(), '{"password":"synthetic"}')
        with self.assertRaises(ValueError):
            run(self.root, backup_parent=self.root / "backups")

    def test_refuses_wal_and_busy_database(self):
        path = self.database()
        connection = sqlite3.connect(path)
        self.addCleanup(connection.close)
        connection.execute('BEGIN IMMEDIATE')
        result = run(self.root, backup_parent=self.backups)
        self.assertEqual(result["files"][0]["status"], "error")
        connection.rollback()
        connection.execute('PRAGMA journal_mode=WAL')
        result = run(self.root, backup_parent=self.backups)
        self.assertEqual(result["files"][0]["status"], "error")

    def test_metadata_flags_are_not_treated_as_credential_values(self):
        from traceguard.audit_redaction import redact_audit
        self.assertEqual(redact_audit({'compose_config_with_secret': False, 'token': None}),
                         {'compose_config_with_secret': False, 'token': None})
