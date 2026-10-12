"""Container-only acceptance helper; requests arrive on stdin, never argv."""
import json
import os
import sys
from pathlib import Path
from traceguard.postgres_store import PostgresAuditStore

request = json.load(sys.stdin)
operation = request['operation']
if operation == 'integration':
    import unittest
    os.environ['TRACEGUARD_TEST_POSTGRES_DSN'] = os.environ['TRACEGUARD_POSTGRES_DSN']
    os.environ['PGPASSWORD'] = Path(os.environ['TRACEGUARD_POSTGRES_PASSWORD_FILE']).read_text().strip()
    suite = unittest.defaultTestLoader.discover('/opt/acceptance/tests', pattern='test_postgres_store_integration.py')
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
    print(json.dumps({'passed': result.wasSuccessful() and result.testsRun == 3 and not result.skipped, 'tests': result.testsRun}))
else:
    store = PostgresAuditStore(os.environ['TRACEGUARD_POSTGRES_DSN'], password_file=os.environ['TRACEGUARD_POSTGRES_PASSWORD_FILE'])
    try:
        if operation == 'seed':
            store.apply_migrations()
            store.apply_migrations()
            store.create_user(username='acceptance-developer', password=request['password'], role='developer')
            result = True
        elif operation == 'get_pending_approval':
            result = store.get_pending_approval(request['id'])
        elif operation == 'list_events':
            result = store.list_events(request['id'])
        else:
            raise ValueError('unsupported acceptance operation')
        print(json.dumps(result, default=str))
    finally:
        store.close()
