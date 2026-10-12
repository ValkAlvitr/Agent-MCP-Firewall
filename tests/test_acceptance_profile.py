"""Profiler runs in a subprocess to avoid patching production classes in tests."""
import os
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(hasattr(os, 'fork'), 'acceptance profiler uses Unix workers')
class AcceptanceProfileTests(unittest.TestCase):
    def test_direct_listener_shutdown_flushes_latest_sample(self):
        script = r'''
import os
import runpy
import signal
from unittest.mock import patch
with patch('runpy.run_module'):
    namespace = runpy.run_path('demo/security_acceptance/profile_gateway.py')
class Probe:
    def call(self): pass
namespace['instrument'](Probe, 'call', 'probe')
Probe().call()
Probe().call()
os.kill(os.getpid(), signal.SIGTERM)
'''
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / 'profile.json'
            result = subprocess.run(
                [sys.executable, '-c', script],
                cwd=Path(__file__).resolve().parents[1],
                env={**os.environ, 'TRACEGUARD_ACCEPTANCE_PROFILE': str(destination)},
                capture_output=True, text=True, timeout=20,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(destination.read_text())['probe']['count'], 2)

    def test_quantiles_failure_and_worker_shutdown_flush(self):
        script = r'''
import json
import os
import runpy
import signal
from unittest.mock import patch

with patch('runpy.run_module'):
    namespace = runpy.run_path('demo/security_acceptance/profile_gateway.py')

class Probe:
    def call(self):
        raise ValueError('synthetic-secret-not-for-report')

namespace['instrument'](Probe, 'call', 'probe')
namespace['instrument'](Probe, 'call', 'batch_probe', batch_only=True)
pid = os.fork()
if pid == 0:
    with patch('time.perf_counter', side_effect=[0, .01234, 1, 1.02567]):
        for _ in range(2):
            try:
                Probe().call()
            except ValueError:
                pass
    assert 'batch_probe' not in namespace['stats']
    token = namespace['in_audit_batch'].set(True)
    try:
        Probe().call()
    except ValueError:
        pass
    finally:
        namespace['in_audit_batch'].reset(token)
    os.kill(os.getpid(), signal.SIGTERM)
    os._exit(1)
_, status = os.waitpid(pid, 0)
assert os.waitstatus_to_exitcode(status) == 0
# The empty supervisor must not overwrite the worker's final snapshot.
namespace['publish']()
raw = namespace['destination'].read_text()
row = json.loads(raw)['probe']
assert row['count'] == 3, row
assert row['p50_ms_upper'] == 12.4, row
assert row['p95_ms_upper'] == 25.7, row
assert row['p99_ms_upper'] == 25.7, row
assert json.loads(raw)['batch_probe']['count'] == 1
assert 'synthetic-secret' not in raw
'''
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, '-c', script],
                cwd=Path(__file__).resolve().parents[1],
                env={**os.environ, 'TRACEGUARD_ACCEPTANCE_PROFILE': str(Path(directory) / 'profile.json')},
                capture_output=True, text=True, timeout=20,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
