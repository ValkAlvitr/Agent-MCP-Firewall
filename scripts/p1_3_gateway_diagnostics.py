"""Project bounded Docker evidence into content-free records before cleanup."""
from __future__ import annotations

import json

from traceguard.gateway_diagnostics import SCHEMA, validate_gateway_failure

SERVICES = ('gateway', 'backend', 'observer', 'tls')
MAX_LOG_BYTES = 2_097_152


def project_gateway_logs(text):
    if type(text) is not str or len(text.encode()) > MAX_LOG_BYTES:
        raise ValueError('gateway_log_budget')
    events, discarded = [], 0
    lines = text.splitlines()
    if len(lines) > 400:
        raise ValueError('gateway_log_budget')
    for line in lines:
        if len(line.encode()) > 8192:
            discarded += 1
            continue
        # Python's unconfigured logger emits message only. Configured loggers
        # may prepend a level/name; match the exact schema-bearing JSON suffix.
        start = line.find('{')
        try:
            value = json.loads(line[start:]) if start >= 0 else None
            if type(value) is not dict or value.get('schema_version') != SCHEMA:
                raise ValueError
            events.append(validate_gateway_failure(value))
        except (ValueError, TypeError):
            discarded += 1
    return {'events': events, 'discarded_lines': discarded,
            'tail_lines_limit': 200, 'byte_limit': MAX_LOG_BYTES}


def project_container_state(container, project):
    labels = container.get('labels', {})
    service = labels.get('com.docker.compose.service')
    state = container.get('state', {})
    restart = container.get('restart_count')
    if (labels.get('com.docker.compose.project') != project or service not in SERVICES
            or state.get('Status') not in {'created','running','paused','restarting','removing','exited','dead'}
            or type(state.get('Running')) is not bool or type(state.get('OOMKilled')) is not bool
            or type(state.get('ExitCode')) is not int or not 0 <= state['ExitCode'] <= 255
            or type(restart) is not int or not 0 <= restart <= 1_000_000):
        raise ValueError('gateway_container_state_invalid')
    return {'service': service, 'status': state['Status'], 'running': state['Running'],
            'oom_killed': state['OOMKilled'], 'exit_code': state['ExitCode'], 'restart_count': restart}


def snapshot_runtime_diagnostics(runtime, command):
    result = {'schema_version':'traceguard_runtime_diagnostics.v1',
              'gateway_logs': None, 'containers': [], 'capture_errors': []}
    try:
        logs = runtime.dc('logs','--no-color','--no-log-prefix','--tail','200','gateway', timeout=30)
        result['gateway_logs'] = project_gateway_logs(logs.stdout + logs.stderr)
    except Exception as exc:
        result['capture_errors'].append('gateway_logs_' + type(exc).__name__)
    try:
        ids = runtime.dc('ps','--all','--quiet',*SERVICES,timeout=30).stdout.split()
        if not ids:
            raise ValueError('gateway_container_state_missing')
        template = ('{"labels":{{json .Config.Labels}},"state":{{json .State}},'
                    '"restart_count":{{json .RestartCount}}}')
        output = command(['docker','inspect','--format',template,*ids],env=runtime.env,timeout=30).stdout
        for line in output.splitlines():
            result['containers'].append(project_container_state(json.loads(line), runtime.project))
        names = [c['service'] for c in result['containers']]
        if len(names) != len(set(names)) or set(names) != set(SERVICES):
            raise ValueError('gateway_container_state_missing')
    except Exception as exc:
        result['capture_errors'].append('container_state_' + type(exc).__name__)
    return result
