"""Sequential AB/BA comparison in one native-filesystem temporary checkout."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
PYTHON = '/tmp/traceguard-regression-venv/bin/python'
OUT = REPO / 'reports/absolute-upload-performance-20260921.json'
baseline = (REPO/'demo/security_acceptance/run.py').read_text()
HERE=Path(__file__).resolve().parent
current=baseline.replace("        config = (REPO / 'deploy/nginx/traceguard.conf').read_text()", "        with socket.socket() as reserved:\n            reserved.bind(('127.0.0.1', 0))\n            nginx_port = reserved.getsockname()[1]\n        config = (REPO / 'deploy/nginx/traceguard.conf').read_text()")
current=current.replace("f'listen 127.0.0.1:{tls_port} ssl;'", "f'listen 127.0.0.1:{nginx_port} ssl proxy_protocol;\\n set_real_ip_from 127.0.0.1;\\n real_ip_header proxy_protocol;'")
current=current.replace('        wait_port(tls_port)\n', '        wait_port(nginx_port)\n'+(HERE/'acceptance_frontend.py.txt').read_text())
digest=lambda data:hashlib.sha256(data.encode()).hexdigest()
summary = {'schema_version': 'absolute_upload_performance.v1', 'scope': 'Same native-filesystem checkout, real local PostgreSQL and TLS Nginx, four same-principal sessions, audit pool 4; sequential balanced AB/BA order. Not production capacity qualification.', 'production_source_changed': False, 'baseline_runner_sha256': digest(baseline), 'candidate_runner_sha256': digest(current), 'runs': []}
with tempfile.TemporaryDirectory(prefix='traceguard-deadline-comparison-') as directory:
    root = Path(directory)
    for name in ['traceguard', 'demo', 'policies', 'tests', 'deploy']:
        shutil.copytree(REPO / name, root / name, ignore=shutil.ignore_patterns('__pycache__', '*.pyc', '.env', '.env.live-mcp'))
    env = {**os.environ, 'PYTHONPATH': str(root), 'PATH': str(Path(PYTHON).parent) + ':' + os.environ['PATH']}
    for index, variant in enumerate(['baseline', 'haproxy', 'haproxy', 'baseline', 'baseline', 'haproxy'], 1):
        (root / 'demo/security_acceptance/run.py').write_text(baseline if variant == 'baseline' else current)
        shutil.rmtree(root / 'demo/security_acceptance/__pycache__', ignore_errors=True)
        label = f'{index}-{variant}'
        report = REPO / f'reports/absolute-upload-performance-{label}-20260921.json'
        command = [PYTHON, '-m', 'demo.security_acceptance.run', '--pg-bin', '/tmp/traceguard-acceptance-binaries/root/usr/lib/postgresql/16/bin', '--nginx', '/tmp/traceguard-acceptance-binaries/root/usr/sbin/nginx', '--library-path', '/tmp/traceguard-acceptance-binaries/root/usr/lib/x86_64-linux-gnu', '--load-smoke', '--audit-pool-size', '4', '--load-requests', '1000', '--out', str(report)]
        with tempfile.TemporaryFile(mode='w+') as log:
            result = subprocess.run(command, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            raise SystemExit(f'Acceptance failed: {label}; inspect structured report')
        data = json.loads(report.read_text())
        assert data['summary']['all_passed']
        expected = digest(baseline if variant == 'baseline' else current)
        assert data['source_sha256']['demo/security_acceptance/run.py'] == expected
        row = {'label': label, 'variant': variant, 'report': str(report.relative_to(REPO)), 'load': data['load_smoke'], 'acceptance': data['summary'], 'postgres_tests_run': data['postgres_tests_run'], 'source_sha256': data['source_sha256']}
        summary['runs'].append(row)
        OUT.write_text(json.dumps(summary, indent=2) + '\n')
        print(json.dumps({'label': label, 'p95_ms': row['load']['p95_ms'], 'errors': row['load']['errors']}), flush=True)
summary['p95_ms_by_variant'] = {variant: [r['load']['p95_ms'] for r in summary['runs'] if r['variant'] == variant] for variant in ['baseline', 'haproxy']}
summary['median_run_p95_ms'] = {key: statistics.median(values) for key, values in summary['p95_ms_by_variant'].items()}
summary['median_p95_change_percent'] = (summary['median_run_p95_ms']['haproxy'] / summary['median_run_p95_ms']['baseline'] - 1) * 100
summary['measured_requests'] = sum(r['load']['completed_requests'] for r in summary['runs'])
summary['request_errors'] = sum(r['load']['errors'] for r in summary['runs'])
summary['limitations'] = ['Three runs per variant cannot establish statistical equivalence or isolate scheduler noise', 'Native filesystem results are not directly comparable to mounted-workspace acceptance', 'Each run starts fresh services; only 4 warmup calls precede the measured load', 'No production edits or archive rebuild performed']
assert digest((REPO / 'demo/security_acceptance/run.py').read_text()) == digest(baseline)
OUT.write_text(json.dumps(summary, indent=2) + '\n')
print('comparison complete', flush=True)
