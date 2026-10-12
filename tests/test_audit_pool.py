import queue
import unittest
from traceguard.audit_pool import AuditStorePool

class Store:
    def __init__(self):
        self.closed = False
        self.fail = False
        self.validations = 0
    def close(self): self.closed = True
    def reset_pool_connection(self):
        if self.fail: raise RuntimeError('broken')
    def validate_pool_connection(self):
        self.validations += 1
        self.reset_pool_connection()

class AuditPoolTests(unittest.TestCase):
    def test_exclusive_bounded_reuse(self):
        pool=AuditStorePool(Store,size=1)
        a=pool.acquire()
        with self.assertRaises(queue.Empty): pool.acquire(timeout=0)
        pool.release(a)
        self.assertIs(pool.acquire(),a)
        self.assertEqual(a.validations,1)
        pool.release(a);pool.close()
        self.assertTrue(a.closed)
    def test_invalid_checkout_fails_before_returning_store(self):
        pool=AuditStorePool(Store,size=1);a=pool.acquire();pool.release(a);a.fail=True
        with self.assertRaises(RuntimeError):pool.acquire()
        self.assertTrue(a.closed)
        b=pool.acquire();self.assertIsNot(a,b);pool.release(b);pool.close()
    def test_failed_reset_discards_connection(self):
        pool=AuditStorePool(Store,size=1);a=pool.acquire();a.fail=True;pool.release(a)
        self.assertTrue(a.closed)
        b=pool.acquire();self.assertIsNot(a,b);pool.release(b);pool.close()
    def test_factory_failure_restores_capacity(self):
        calls=[]
        def factory():
            calls.append(1)
            if len(calls)==1:raise RuntimeError('unavailable')
            return Store()
        pool=AuditStorePool(factory,size=1)
        with self.assertRaises(RuntimeError):pool.acquire()
        a=pool.acquire(timeout=0);pool.release(a);pool.close()
    def test_shutdown_closes_inflight_on_return(self):
        pool=AuditStorePool(Store,size=1);a=pool.acquire();pool.close();pool.release(a)
        self.assertTrue(a.closed)
        with self.assertRaises(RuntimeError):pool.acquire(timeout=0)
