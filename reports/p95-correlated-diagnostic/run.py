"""Run temporary profiling copies; production source stays unchanged."""
import json
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
PYTHON = '/tmp/traceguard-regression-venv/bin/python'
parser = argparse.ArgumentParser()
parser.add_argument('--switch-interval', type=float)
args = parser.parse_args()
if args.switch_interval is not None and not .0001 <= args.switch_interval <= .01:
    parser.error('diagnostic interval must be between 0.0001 and 0.01 seconds')
code = '''
import sys
from pathlib import Path
from demo.security_acceptance import run, load
sessions=int(sys.argv.pop(1))
policy=sys.argv.pop(1)
original=load.run_load
def controlled(**kwargs):
    kwargs['sessions']=sessions
    return original(**kwargs)
load.run_load=controlled
if policy!='native':
    source=Path(run.__file__).read_text()
    old="policy = REPO / 'policies/default.yaml'"
    assert source.count(old)==1
    exec(compile(source.replace(old,"policy = Path("+repr(policy)+")"),run.__file__,'exec'),run.__dict__)
run.main()
'''
with tempfile.TemporaryDirectory(prefix='traceguard-correlated-') as directory:
    root = Path(directory)
    for name in ['traceguard', 'demo', 'policies', 'tests', 'deploy']:
        shutil.copytree(REPO/name, root/name, ignore=shutil.ignore_patterns('__pycache__', '*.pyc', '.env', '.env.live-mcp'))
    shutil.copyfile(Path(__file__).with_name('profiler.py'), root/'demo/security_acceptance/profile_gateway.py')
    variants = [('native-1', 1, 'native'), ('native-4-a', 4, 'native'),
                ('native-4-b', 4, 'native'), ('mounted-policy-4', 4, str(REPO/'policies/default.yaml'))]
    if args.switch_interval is not None:
        profiler = root/'demo/security_acceptance/profile_gateway.py'
        profiler.write_text(profiler.read_text().replace('output = Path(',
            'sys.setswitchinterval('+repr(args.switch_interval)+')\noutput = Path(', 1))
        tag = str(args.switch_interval).replace('.', '_')
        variants = [(f'native-4-switch-{tag}-{trial}', 4, 'native') for trial in ('a', 'b')]
    for label, sessions, policy in variants:
        output = REPO/'reports'/f'p95-correlated-{label}-20260920.json'
        command = [PYTHON, '-c', code, str(sessions), policy,
                   '--pg-bin', '/tmp/traceguard-acceptance-binaries/root/usr/lib/postgresql/16/bin',
                   '--nginx', '/tmp/traceguard-acceptance-binaries/root/usr/sbin/nginx',
                   '--library-path', '/tmp/traceguard-acceptance-binaries/root/usr/lib/x86_64-linux-gnu',
                   '--load-smoke', '--audit-pool-size', '4', '--load-requests', '1000',
                   '--profile-gateway', '--out', str(output)]
        with open('/tmp/traceguard-correlated-'+label+'.log', 'w') as log:
            result = subprocess.run(command, cwd=root, env={**os.environ, 'PYTHONPATH': str(root),
                'PATH': str(Path(PYTHON).parent)+':'+os.environ['PATH']}, stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            raise SystemExit('acceptance failed: '+label)
        report = json.loads(output.read_text())
        report['experiment'] = {'label': label, 'sessions': sessions,
            'source': 'native temporary copy', 'policy_location': 'native' if policy=='native' else 'mounted workspace',
            'profiler': 'reports/p95-correlated-diagnostic/profiler.py', 'production_source_changed': False}
        report['experiment']['gateway_switch_interval_seconds'] = args.switch_interval or .005
        # Override the generic runner's original description for this diagnostic.
        report['timing_scope'] = 'Request-correlated numeric wall and thread CPU times; see each timing summary for nesting and tail cohort limits.'
        output.write_text(json.dumps(report, indent=2)+'\n')
        print(label, report['summary'], 'P95', report['load_smoke']['p95_ms'], flush=True)
