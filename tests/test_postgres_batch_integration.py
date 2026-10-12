"""Real PostgreSQL batch atomicity, parameter binding and redaction."""
import json
import os
import unittest
from dataclasses import replace
from uuid import uuid4

from traceguard.models import TraceEvent
from traceguard.postgres_store import PostgresAuditStore, drop_test_schema


@unittest.skipUnless(os.environ.get('TRACEGUARD_TEST_POSTGRES_DSN'), 'PostgreSQL DSN required')
class PostgresBatchIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.dsn = os.environ['TRACEGUARD_TEST_POSTGRES_DSN']
        self.schema = 'traceguard_test_batch_' + uuid4().hex
        self.store = PostgresAuditStore(self.dsn, schema=self.schema)
        self.store.apply_migrations()
        self.sid = self.store.create_session(kind='test', name='batch')

    def tearDown(self):
        self.store.close()
        drop_test_schema(self.dsn, self.schema)

    def events(self, count):
        return [TraceEvent(trace_id=str(i), event_type='decision', payload={
            'token': 'synthetic-batch-secret',
            'note': "普通文本'); DROP TABLE audit_events; --",
        }) for i in range(count)]

    def test_large_generator_batch_redacted_and_committed(self):
        self.store.add_events(self.sid, iter(self.events(11001)))
        rows = self.store.list_events(self.sid, limit=12000)
        self.assertEqual(len(rows), 11001)
        self.assertNotIn('synthetic-batch-secret', json.dumps(rows))
        self.assertTrue(all(row['payload']['note'] == "普通文本'); DROP TABLE audit_events; --" for row in rows))
        self.store.add_events(self.sid, iter(()))
        self.assertEqual(len(self.store.list_events(self.sid, limit=12000)), 11001)

    def test_late_constraint_failure_rolls_back_all_chunks(self):
        from psycopg.errors import CheckViolation
        self.store._execute("ALTER TABLE audit_events ADD CONSTRAINT reject_test_event CHECK (event_type <> 'reject_test')")
        events = self.events(1001)
        events[-1] = replace(events[-1], event_type='reject_test')
        with self.assertRaises(CheckViolation):
            self.store.add_events(self.sid, events)
        self.assertEqual(self.store.list_events(self.sid), [])
        self.store.add_events(self.sid, self.events(1))
        self.assertEqual(len(self.store.list_events(self.sid)), 1)
