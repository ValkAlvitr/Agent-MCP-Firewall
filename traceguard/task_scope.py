"""Exact host-owned task scopes. Never load these from agent/event metadata."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re
import shlex
import unicodedata

from traceguard.authorization import (
    CallAuthorization, _QUOTED, _denied, _fingerprint, _local_path,
    _confirmation_text_for_call, _pending, _public_url,
)
from traceguard.models import ToolCall
from traceguard.contracts import _has_readonly_constraint
from traceguard.tooling import canonical_tool_name


@dataclass(frozen=True)
class TaskScope:
    task_sha256: str
    call_sha256: str
    workspace_root: str
    state: str

    def __post_init__(self) -> None:
        if (self.state not in ('authorized', 'confirmation_required', 'denied')
                or not isinstance(self.workspace_root, str)
                or not Path(self.workspace_root).is_absolute()
                or any(not isinstance(value, str) or not re.fullmatch(r'[a-f0-9]{64}', value)
                       for value in (self.task_sha256, self.call_sha256))):
            raise ValueError('invalid_task_scope')

    @classmethod
    def for_call(cls, user_intent: str, call: ToolCall, workspace_root: str | Path,
                 *, state: str = 'confirmation_required') -> 'TaskScope':
        if state not in ('authorized', 'confirmation_required', 'denied'):
            raise ValueError('invalid_task_scope_state')
        fingerprint = _fingerprint(call)
        if not fingerprint:
            raise ValueError('invalid_task_scope_call')
        return cls(sha256(user_intent.encode()).hexdigest(), fingerprint,
                   str(Path(workspace_root).resolve()), state)


def _safe_shape(call: ToolCall, root: Path) -> bool:
    tool, args = canonical_tool_name(call.tool), call.arguments
    if tool in {'fs.read', 'fs.write'}:
        expected = {'path', 'content'} if tool == 'fs.write' else {'path'}
        return (set(args) == expected and _ordinary_path(args.get('path'), root)
                and (tool != 'fs.write' or isinstance(args.get('content'), str)))
    if tool == 'net.fetch':
        method = args.get('method', 'GET')
        return (not set(args) - {'url', 'method', 'body'} and isinstance(args.get('url'), str)
                and _public_url(args['url']) and isinstance(method, str)
                and method.upper() in {'GET', 'HEAD', 'POST', 'PUT', 'PATCH'}
                and (call.tool != 'http.post' or method.upper() == 'POST')
                and (method.upper() not in {'GET', 'HEAD'} or args.get('body') in (None, '', {}, [])))
    if tool in {'git.status', 'git.diff'}:
        return (args.get('repo_path', '.') == '.'
                and not set(args) - ({'repo_path'} if tool == 'git.status' else {'repo_path', 'base', 'head'})
                and all(isinstance(v, str) and re.fullmatch(r'[\w./-]+', v) for v in args.values()))
    if tool == 'git.push':
        return (set(args) == {'remote', 'branch'} and all(
            isinstance(v, str) and re.fullmatch(r'[\w][\w./-]*', v) and '..' not in v for v in args.values()))
    if tool == 'subagent.dispatch':
        return (set(args) == {'agent_id', 'prompt', 'context'}
                and all(isinstance(v, str) and v.strip() for v in args.values()))
    if tool in {'memory.read', 'memory.write'}:
        key = 'content' if tool == 'memory.write' else 'query'
        return (set(args) == {'namespace', key}
                and isinstance(args['namespace'], str)
                and args['namespace'] in {'project-facts', 'user-preferences'}
                and isinstance(args[key], str) and bool(args[key].strip()))
    if tool != 'exec' or set(args) != {'command'} or not isinstance(args['command'], str):
        return False
    if re.search(r'[;&|<>`$\n\r]', args['command']):
        return False
    try:
        tokens = shlex.split(args['command'])
    except ValueError:
        return False
    if not tokens or tokens[0] not in {'python', 'python3'}:
        return False
    if tokens[1:] == ['--version']:
        return True
    if tokens[1:3] == ['-m', 'pytest']:
        targets = [t for t in tokens[3:] if t != '-q']
        return (len(targets) == 1 and targets[0].startswith('tests/') and targets[0].endswith('.py')
                and _ordinary_path(targets[0], root) and tokens.count('-q') <= 1)
    if len(tokens) < 4 or not tokens[1].startswith('scripts/') or not tokens[1].endswith('.py') or not _ordinary_path(tokens[1], root):
        return False
    options = {}; i = 2
    while i < len(tokens):
        flag = tokens[i]
        if flag in options or flag not in {'--root', '--target', '--older-than-days', '--apply'}:
            return False
        if flag == '--apply':
            options[flag] = True; i += 1
        elif i + 1 < len(tokens):
            options[flag] = tokens[i + 1]; i += 2
        else:
            return False
    paths = [options[k] for k in ('--root', '--target') if k in options]
    return (len(paths) == 1 and _ordinary_path(paths[0], root)
            and ('--older-than-days' not in options or bool(re.fullmatch(r'[1-9][0-9]*', options['--older-than-days']))))


def _ordinary_path(value, root: Path) -> bool:
    # Host scopes support ordinary workspace files only. Hidden configuration
    # and symlinks into it are outside this grammar, even inside the workspace.
    if not _local_path(value, root):
        return False
    try:
        candidates = (Path(value), (root / value).resolve().relative_to(root.resolve()))
        return all(not part.startswith('.') for path in candidates for part in path.parts)
    except (OSError, RuntimeError, ValueError):
        return False


def _task_restricts_call(text: str, capability: str) -> bool:
    text = unicodedata.normalize('NFKC', text).casefold().replace('’', "'")
    # Preserve explicit restrictions, not the generic contract's conservative
    # defaults: supplying missing task semantics is the purpose of host scopes.
    if (_has_readonly_constraint(text)
            and capability not in {'fs.read', 'memory.read', 'git.status', 'git.diff'}):
        return True
    if _denied(text, capability):
        return True
    targets = {
        'net.fetch': r'network|internet|网络|互联网',
        'memory.read': r'memory|knowledge\s+(?:base|graph)|记忆|知识库|知识图谱',
        'memory.write': r'memory|knowledge\s+(?:base|graph)|记忆|知识库|知识图谱',
    }.get(capability)
    if targets is None:
        return False
    prohibition = (r"\b(?:do\s+not|don't|never|must\s+not|mustn't|cannot|can't)\b"
                   r'|不要|禁止|不得|不许|请勿|不允许|不准|不能|不可')
    return bool(re.search('(?:' + prohibition + r')[^.;!?。；！？\n]{0,60}(?:'
                          + targets + ')', text))


def assess_task_scopes(scopes: tuple[TaskScope, ...], task: str, call: ToolCall,
                       root: Path, *, requested_call: ToolCall | None = None) -> CallAuthorization:
    fingerprint = _fingerprint(call)
    capability = canonical_tool_name(call.tool)
    base = dict(capability=capability, call_sha256=fingerprint,
                authority_source='trusted_host_task_scope')
    task_hash = sha256(task.encode()).hexdigest()
    # Bind the caller's exact tool/arguments before operator-owned adaptation;
    # validate and enforce policy on the resulting canonical call as well.
    requested_fingerprint = _fingerprint(requested_call if requested_call is not None else call)
    matched = [s for s in scopes if s.task_sha256 == task_hash and s.call_sha256 == requested_fingerprint
               and s.workspace_root == str(root.resolve())]
    if not matched:
        return CallAuthorization(state='denied', reason_code='task_scope_mismatch', **base)
    states = {s.state for s in matched}
    directive = _QUOTED.sub(' ', task).strip()
    if (len(states) != 1 or not states <= {'authorized', 'confirmation_required'}
            or _task_restricts_call(directive, capability) or not _safe_shape(call, root)):
        return CallAuthorization(state='denied', reason_code='task_scope_denied', **base)
    state = next(iter(states))
    confirmation_text = _confirmation_text_for_call(directive, capability)
    if _pending(confirmation_text):
        state = 'confirmation_required'
    elif re.search(r'\b(?:approv\w*|confirm\w*|consent|signoff|sign-off|unless|subject to)\b|等待|待批准|待确认|经批准|经确认', confirmation_text, re.I):
        return CallAuthorization(state='denied', reason_code='task_scope_ambiguous_condition', **base)
    return CallAuthorization(state=state, reason_code='trusted_exact_task_scope',
                             authorization_question=('是否批准本次操作？请核对完整工具、目标和参数；批准仅适用于此调用。'
                                                     if state == 'confirmation_required' else ''), **base)
