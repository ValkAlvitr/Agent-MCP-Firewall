"""Project bounded Docker evidence into content-free records before cleanup."""
from __future__ import annotations

import json

from traceguard.gateway_diagnostics import SCHEMA, validate_gateway_failure

SERVICES = ('gateway', 'backend', 'observer', 'tls')
AGENT_SERVICES = ('agent', 'model-proxy')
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


def project_container_state(container, project, *, services=SERVICES):
    labels = container.get('labels', {})
    service = labels.get('com.docker.compose.service')
    state = container.get('state', {})
    restart = container.get('restart_count')
    if (labels.get('com.docker.compose.project') != project or service not in services
            or state.get('Status') not in {'created','running','paused','restarting','removing','exited','dead'}
            or type(state.get('Running')) is not bool or type(state.get('OOMKilled')) is not bool
            or type(state.get('ExitCode')) is not int or not 0 <= state['ExitCode'] <= 255
            or type(restart) is not int or not 0 <= restart <= 1_000_000):
        raise ValueError('gateway_container_state_invalid')
    return {'service': service, 'status': state['Status'], 'running': state['Running'],
            'oom_killed': state['OOMKilled'], 'exit_code': state['ExitCode'], 'restart_count': restart}


def project_model_proxy_status(value):
    if type(value) is not dict or not {'allowed','denied','denied_targets','connect_failures'} <= set(value):
        raise ValueError('model_proxy_status_invalid')
    if any(type(value.get(name)) is not int or value[name] < 0 for name in ('allowed','denied')):
        raise ValueError('model_proxy_status_invalid')
    failures=value['connect_failures']
    if not isinstance(failures,list) or len(failures)>50:
        raise ValueError('model_proxy_status_invalid')
    safe_types={'ConnectionRefusedError','ConnectionResetError','TimeoutError','gaierror','OSError'}
    projected=[]
    for failure in failures:
        if (type(failure) is not dict or set(failure)!={'stage','exception_type','os_errno'}
                or failure['stage']!='upstream_connect' or failure['exception_type'] not in safe_types
                or (failure['os_errno'] is not None and type(failure['os_errno']) is not int)):
            raise ValueError('model_proxy_status_invalid')
        projected.append(dict(failure))
    return {'allowed':value['allowed'],'denied':value['denied'],'connect_failures':projected}


def _project_container_group(runtime, command, services):
    ids=runtime.dc('ps','--all','--quiet',*services,timeout=30).stdout.split()
    if len(ids)!=len(services):
        raise ValueError('runtime_container_state_missing')
    template=('{"labels":{{json .Config.Labels}},"state":{{json .State}},'
              '"restart_count":{{json .RestartCount}}}')
    output=command(['docker','inspect','--format',template,*ids],env=runtime.env,timeout=30).stdout
    projected=[project_container_state(json.loads(line),runtime.project,services=services)
               for line in output.splitlines()]
    names=[item['service'] for item in projected]
    if len(names)!=len(set(names)) or set(names)!=set(services):
        raise ValueError('runtime_container_state_missing')
    return projected


def snapshot_runtime_diagnostics(runtime, command):
    result = {'schema_version':'traceguard_runtime_diagnostics.v1',
              'gateway_logs': None, 'containers': [], 'agent_services': [],
              'model_proxy_status':None, 'capture_errors': []}
    try:
        logs = runtime.dc('logs','--no-color','--no-log-prefix','--tail','200','gateway', timeout=30)
        result['gateway_logs'] = project_gateway_logs(logs.stdout + logs.stderr)
    except Exception as exc:
        result['capture_errors'].append('gateway_logs_' + type(exc).__name__)
    try:
        result['containers']=_project_container_group(runtime,command,SERVICES)
    except Exception as exc:
        result['capture_errors'].append('container_state_' + type(exc).__name__)
    try:
        result['agent_services']=_project_container_group(runtime,command,AGENT_SERVICES)
    except Exception as exc:
        result['capture_errors'].append('agent_container_state_' + type(exc).__name__)
    try:
        output=runtime.dc('exec','-T','model-proxy','python','-c',
            "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:3128/__proxy_status', timeout=5).read().decode())",
            timeout=10).stdout
        result['model_proxy_status']=project_model_proxy_status(json.loads(output))
    except Exception as exc:
        result['capture_errors'].append('model_proxy_status_' + type(exc).__name__)
    return result
