"""Bounded exclusive leases of PostgreSQL audit stores, never MCP backends."""
import queue
import threading


class AuditStorePool:
    def __init__(self, factory, *, size=4):
        if size < 1:
            raise ValueError('pool size must be positive')
        self.factory = factory
        self.slots = queue.Queue(maxsize=size)
        self.lock = threading.Lock()
        self.closed = False
        for _ in range(size):
            self.slots.put(None)

    def acquire(self, timeout=5):
        store = self.slots.get(timeout=timeout)
        try:
            with self.lock:
                if self.closed:
                    raise RuntimeError('audit pool closed')
            if store is None:
                store = self.factory()
            else:
                store.validate_pool_connection()
            return store
        except Exception:
            if store is not None:
                self._close(store)
            self.slots.put(None)
            raise

    def release(self, store):
        try:
            store.reset_pool_connection()
        except Exception:
            self._close(store)
            store = None
        with self.lock:
            if self.closed:
                if store is not None:
                    self._close(store)
                store = None
            self.slots.put_nowait(store)

    def close(self):
        with self.lock:
            self.closed = True
            while True:
                try:
                    store = self.slots.get_nowait()
                except queue.Empty:
                    break
                if store is not None:
                    self._close(store)

    @staticmethod
    def _close(store):
        try:
            store.close()
        except Exception:
            pass
