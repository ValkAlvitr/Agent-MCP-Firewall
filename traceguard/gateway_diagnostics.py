"""Strict, content-free gateway failure records; never serialize error prose."""
from __future__ import annotations

import hashlib
import json
import re

from traceguard.mcp_diagnostics import _TYPES
from traceguard.mcp_http_types import DeliveryState, MCPHTTPError

SCHEMA = 'traceguard_gateway_failure.v1'
_STAGES = frozenset({'session_setup', 'audit_open', 'guard_setup', 'dispatch', 'audit_persist'})
_METHODS = frozenset({'initialize', 'notifications/initialized', 'ping', 'tools/list', 'tools/call'})
_EXCEPTIONS = _TYPES | {'OperationalError', 'IntegrityError', 'BrokenPipeError',
                        'ConnectionResetError', 'JSONDecodeError'}
_FIELDS = {'schema_version', 'stage', 'method', 'request_id_sha256',
           'session_id_sha256', 'error_chain'}
_ERROR_FIELDS = {'exception_type', 'http_status', 'cause_type', 'attempts', 'delivery_state'}


def _integer(value, low, high):
    return type(value) is int and low <= value <= high


def _enum(value, choices):
    return type(value) is str and value in choices


def _type_name(error):
    name = type(error).__name__
    return name if name in _EXCEPTIONS else 'Exception'


def gateway_failure_evidence(error, *, stage, method, request_id, session_id):
    chain, seen = [], set()
    while isinstance(error, BaseException) and id(error) not in seen and len(chain) < 3:
        seen.add(id(error))
        # Only our transport exception's explicit structured fields are read.
        fields = vars(error) if isinstance(error, MCPHTTPError) else {}
        status, cause, attempts = (fields.get(k) for k in ('status', 'cause_type', 'attempts'))
        delivery = fields.get('delivery_state')
        chain.append({'exception_type': _type_name(error),
                      'http_status': status if _integer(status, 100, 599) else None,
                      'cause_type': cause if _enum(cause, _EXCEPTIONS) else None,
                      'attempts': attempts if _integer(attempts, 1, 1_000_000) else None,
                      'delivery_state': delivery.value if type(delivery) is DeliveryState else None})
        error = error.__cause__ or (None if error.__suppress_context__ else error.__context__)
    value = {'schema_version': SCHEMA, 'stage': stage, 'method': method,
             'request_id_sha256': hashlib.sha256(json.dumps(request_id,
                 ensure_ascii=True, separators=(',', ':')).encode()).hexdigest(),
             'session_id_sha256': (hashlib.sha256(session_id.encode()).hexdigest()
                                   if type(session_id) is str else None),
             'error_chain': chain}
    return validate_gateway_failure(value)


def validate_gateway_failure(value):
    def invalid():
        raise ValueError('gateway_failure_invalid')
    if (type(value) is not dict or set(value) != _FIELDS
            or value['schema_version'] != SCHEMA
            or not _enum(value['stage'], _STAGES) or not _enum(value['method'], _METHODS)):
        invalid()
    for name in ('request_id_sha256', 'session_id_sha256'):
        digest = value[name]
        if name == 'session_id_sha256' and digest is None:
            continue
        if type(digest) is not str or not re.fullmatch('[0-9a-f]{64}', digest):
            invalid()
    chain = value['error_chain']
    if type(chain) is not list or not 1 <= len(chain) <= 3:
        invalid()
    for error in chain:
        if (type(error) is not dict or set(error) != _ERROR_FIELDS
                or not _enum(error['exception_type'], _EXCEPTIONS)
                or error['cause_type'] is not None and not _enum(error['cause_type'], _EXCEPTIONS)
                or error['http_status'] is not None and not _integer(error['http_status'], 100, 599)
                or error['attempts'] is not None and not _integer(error['attempts'], 1, 1_000_000)
                or error['delivery_state'] is not None
                   and not _enum(error['delivery_state'], {'sent','not_sent','unknown'})):
            invalid()
    return {**value, 'error_chain': [dict(error) for error in chain]}
