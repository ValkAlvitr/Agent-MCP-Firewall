"""Isolated native-filesystem wait diagnostics, never changes live source."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
PYTHON = '/tmp/traceguard-regression-venv/bin/python'
with tempfile.TemporaryDirectory(prefix='traceguard-waits-') as directory:
    root = Path(directory)
    for name in ['traceguard', 'demo', 'policies', 'tests', 'deploy']:
        shutil.copytree(REPO/name, root/name, ignore=shutil.ignore_patterns('__pycache__', '*.pyc', '.env', '.env.live-mcp'))
    shutil.copyfile(Path(__file__).with_name('gateway_sampler.py'), root/'demo/security_acceptance/profile_gateway.py')
    shutil.copyfile(Path(__file__).with_name('monitor.py'), root/'demo/security_acceptance/wait_monitor.py')
    runner = root/'demo/security_acceptance/run.py'
    original = runner.read_text()
    needle = '            from demo.security_acceptance.load import run_load'
    assert original.count(needle) == 1
    for label, sessions in [('native-1', 1), ('native-4-a', 4), ('native-4-b', 4)]:
        hook = needle + '''
            from demo.security_acceptance.wait_monitor import measured_load
            original_load = run_load
            def run_load(**kwargs):
                kwargs['sessions'] = SESSIONS
                return measured_load(original_load, processes=processes, dsn=dsn, password=pg_password, **kwargs)'''.replace('SESSIONS',str(sessions))
        runner.write_text(original.replace(needle, hook).replace("'-c', 'max_connections=40'", "'-c', 'max_connections=40', '-c', 'track_wal_io_timing=on'"))
        output = REPO/'reports'/f'p95-waits-{label}-20260920.json'
        command = [PYTHON, '-m', 'demo.security_acceptance.run',
                   '--pg-bin', '/tmp/traceguard-acceptance-binaries/root/usr/lib/postgresql/16/bin',
                   '--nginx', '/tmp/traceguard-acceptance-binaries/root/usr/sbin/nginx',
                   '--library-path', '/tmp/traceguard-acceptance-binaries/root/usr/lib/x86_64-linux-gnu',
                   '--load-smoke', '--audit-pool-size', '4', '--load-requests', '1000',
                   '--profile-gateway', '--out', str(output)]
        with open('/tmp/traceguard-waits-'+label+'.log', 'w') as log:
            result = subprocess.run(command, cwd=root, env={**os.environ,'PYTHONPATH':str(root),
                 'PATH': str(Path(PYTHON).parent)+':'+os.environ['PATH']}, stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            raise SystemExit('acceptance failed: '+label)
        report = json.loads(output.read_text())
        report['experiment'] = {'source_location':'native temporary copy', 'policy_location':'native',
            'sessions':sessions, 'postgres_track_wal_io_timing':True, 'production_source_changed':False,
            'diagnostic_scripts':'reports/p95-waits-diagnostic/'}
        report['timing_scope'] = 'Biased Python active-handler stack snapshots plus external /proc and pg_stat_activity polling; no exact off-CPU attribution.'
        output.write_text(json.dumps(report,indent=2)+'\n')
        print(label,report['summary'],'P95',report['load_smoke']['p95_ms'],flush=True)
