import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

@unittest.skipUnless(os.environ.get('TRACEGUARD_TEST_POSTGRES_DSN'), 'TRACEGUARD_TEST_POSTGRES_DSN is not set')
class AuditPoolIntegrationTests(unittest.TestCase):
    def setUp(self):
        from traceguard.postgres_store import PostgresAuditStore, drop_test_schema
        from traceguard.audit_pool import AuditStorePool
        self.dsn=os.environ['TRACEGUARD_TEST_POSTGRES_DSN']
        self.schema='traceguard_test_pool_'+uuid4().hex
        self.admin=PostgresAuditStore(self.dsn,schema=self.schema)
        self.admin.apply_migrations()
        self.addCleanup(lambda:drop_test_schema(self.dsn,self.schema))
        self.addCleanup(self.admin.close)
        self.pool=AuditStorePool(lambda:PostgresAuditStore(self.dsn,schema=self.schema),size=1)
        self.addCleanup(self.pool.close)

    def test_terminated_idle_connection_is_rejected_then_replaced(self):
        store=self.pool.acquire()
        pid=store._connection.info.backend_pid
        self.pool.release(store)
        self.admin._execute('SELECT pg_terminate_backend(%s)',(pid,))
        with self.assertRaises(Exception):self.pool.acquire()
        fresh=self.pool.acquire()
        try:
            self.assertNotEqual(fresh._connection.info.backend_pid,pid)
            self.assertIsNotNone(fresh.create_session(kind='test',name='replacement'))
        finally:self.pool.release(fresh)

    def test_uncommitted_state_does_not_cross_leases(self):
        store=self.pool.acquire()
        store._connection.execute("INSERT INTO audit_sessions (id,kind,name,user_request,metadata,created_at) VALUES (%s,'test','uncommitted','','{}',0)",('uncommitted',))
        self.pool.release(store)
        next_store=self.pool.acquire()
        try:self.assertIsNone(next_store.get_session('uncommitted'))
        finally:self.pool.release(next_store)

    def test_concurrent_leases_persist_isolated_audit_batches(self):
        from traceguard.models import TraceEvent
        def write(index):
            store=self.pool.acquire(timeout=10)
            try:
                sid=store.create_session(kind='test',name=str(index))
                store.add_events(sid,[TraceEvent(event_type='decision',trace_id=str(index),payload={'index':index,'token':'synthetic-private'})])
                return sid,index
            finally:self.pool.release(store)
        with ThreadPoolExecutor(max_workers=8) as executor:rows=list(executor.map(write,range(24)))
        for sid,index in rows:
            events=self.admin.list_events(sid)
            self.assertEqual(len(events),1)
            self.assertEqual(events[0]['payload']['index'],index)
            self.assertEqual(events[0]['payload']['token'],'[REDACTED]')
