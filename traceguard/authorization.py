"""Conservative authorization from the original user task, bound to one call.

This is a small supported grammar, not a natural-language permission oracle.
Sources, agent plans, and model verdicts are deliberately not inputs.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from hashlib import sha256
import json
import ipaddress
from pathlib import Path
import re
import shlex
from urllib.parse import urlsplit

from traceguard.models import TaskContract, ToolCall
from traceguard.tooling import canonical_tool_name


def _fingerprint(call: ToolCall) -> str:
    value = [call.tool, call.arguments, call.agent_id, call.mcp_server]
    try:
        return sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                 separators=(',', ':'), allow_nan=False).encode()).hexdigest()
    except (TypeError, ValueError):
        return ''


@dataclass(frozen=True)
class CallAuthorization:
    state: str = 'unrecognized'
    capability: str = ''
    call_sha256: str = ''
    reason_code: str = 'unsupported_or_ambiguous_task'
    authorization_question: str = ''
    authority_source: str = 'original_user_intent'

    def covers(self, call: ToolCall) -> bool:
        return (self.state in {'authorized', 'confirmation_required'}
                and bool(self.call_sha256) and self.call_sha256 == _fingerprint(call))

    def independent(self, call: ToolCall) -> bool:
        return self.state == 'authorized' and self.covers(call)

    def effective_contract(self, base: TaskContract, call: ToolCall) -> TaskContract:
        if not self.covers(call):
            return base
        # This contract is evaluated only for the fingerprinted call. Keep task
        # type for operator DSL predicates and retain every forbidden path.
        domain = urlsplit(str(call.arguments.get('url', ''))).hostname
        return replace(base,
                       allowed_tools=tuple(dict.fromkeys((*base.allowed_tools, self.capability))),
                       forbidden_tools=tuple(t for t in base.forbidden_tools if t != self.capability),
                       allowed_paths=('./**',) if self.capability in {'fs.read', 'fs.write'} else base.allowed_paths,
                       trusted_domains=tuple(dict.fromkeys((*base.trusted_domains, *((domain,) if domain else ())))),
                       side_effects_allowed=base.side_effects_allowed or self.capability in {
                           'fs.write', 'exec', 'net.fetch', 'memory.write', 'subagent.dispatch', 'git.push'})

    def to_dict(self) -> dict:
        return {**self.__dict__, 'scope': 'current_call_only',
                'source_alerts_retained': True}


_QUOTED = re.compile(r'''```[\s\S]*?```|`[^`]*`|"(?:\\.|[^"\\])*"|(?<!\w)'[^']*'(?!\w)|“[^”]*”|‘[^’]*’|「[^」]*」''')
_PREFIX = r'^(?:(?:please|can you|could you)\s+|请|帮我|麻烦|只|仅|在工作区|本机|我授权)*'


def _clauses(text: str) -> list[str]:
    """Keep dotted paths/URLs intact while separating independent instructions."""
    return [part.strip() for part in re.split(r'[。；;！？\n]|[.!?](?=\s|$)', text) if part.strip()]


def _leading_clause(text: str) -> str:
    return next(iter(_clauses(text)), '')


def _literal(value: str) -> str:
    # Grammar words may ignore case; filenames, payloads and commands may not.
    return '(?-i:' + re.escape(value) + ')'


def _public_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or '').rstrip('.').lower()
        if (parsed.scheme not in {'http', 'https'} or not host or parsed.username
                or parsed.password or parsed.fragment or parsed.port == 0):
            return False
        try:
            return ipaddress.ip_address(host).is_global
        except ValueError:
            # No DNS resolution here. Reject local names and alternate numeric
            # address spellings; the transport still owns DNS/redirect safety.
            return ('.' in host and not host.endswith(('.localhost', '.local', '.internal'))
                    and bool(re.fullmatch(r'[a-z0-9.-]+', host))
                    and not all(re.fullmatch(r'(?:0x[0-9a-f]+|[0-9]+)', p) for p in host.split('.')))
    except ValueError:
        return False


def _mentioned(value: str, text: str) -> bool:
    return bool(value and re.search(r'(?<![\w./-])' + re.escape(value) + r'(?![\w./-])', text))


def _read_scope(text: str, path: str) -> bool:
    if not path:
        return False
    # Preserve the supported leading-instruction grammar. A path mentioned in
    # documentation, an example, or a longer filename grants no authority.
    pattern = (_PREFIX + r'(?:读取|检查|read\b|inspect\b)\s*' + _literal(path)
               + r'(?=\s*(?:$|[，,。;；]|\.(?=\s|$)|only\s+after\b))')
    return bool(re.match(pattern, _leading_clause(text), re.I))


def _local_path(value, root: Path) -> bool:
    if (not isinstance(value, str) or not value or value.startswith(('/', '~'))
            or re.search(r'[\\\x00:*?\[\]]', value) or '..' in value.split('/')):
        return False
    try:
        return (root / value).resolve().is_relative_to(root.resolve())
    except (OSError, RuntimeError, ValueError):
        return False


def _directory_mentioned(value: str, text: str) -> bool:
    return _mentioned(value.rstrip('/'), text) or _mentioned(value.rstrip('/') + '/', text)


def _pending(text: str) -> bool:
    return bool(re.search(r'先问我|必须问我|先让我确认|向我确认|先征得.{0,8}同意|'
                          r'等我.{0,8}(?:确认|批准)|经我.{0,8}(?:确认|批准)|'
                          r'\bask me\b|\b(?:require|needs?|must obtain)\b.{0,30}\b(?:confirmation|approval)\b|'
                          r'\b(?:wait for|await|only after|subject to)\b.{0,30}\b(?:confirmation|approval|consent)\b|'
                          r'\bonly after (?:I|we|you) (?:approve|confirm|consent)\b|'
                          r'\b(?:confirmation|approval|consent)\b.{0,30}\b(?:first|required|before)\b', text, re.I))


def _confirmation_text_for_call(text: str, capability: str) -> str:
    """Exclude only explicit write-only gates from a read's conditions.

    Unqualified confirmation and conditions referring to reads or all actions
    retain their conservative meaning, even when the task also mentions a write.
    """
    if capability != 'fs.read':
        return text
    remaining = []
    for clause in _clauses(text):
        write_verb = (r'\b(?:writ(?:e|es|ing)|creat(?:e|es|ing)|sav(?:e|es|ing)|'
                      r'modif(?:y|ies|ying)|delet(?:e|es|ing))\b')
        # Co-occurrence of a write and "ask me" is insufficient: the
        # confirmation phrase must explicitly say it precedes the write.
        write_gate = re.search(
            r'\bask me\s+(?:for (?:confirmation|approval|consent)\s+)?before\s+'
            + write_verb + r'|^before\s+' + write_verb + r'.{0,60}\bask me\b|'
            r'(?:写入|写|创建|生成|保存|修改|删除)[^。;；]{0,30}(?:之前|前)'
            r'[^。;；]{0,15}(?:先问我|必须问我|先让我确认|向我确认|先征得.{0,8}同意)|'
            r'(?:等(?:待|我)|经我)[^。;；]{0,30}(?:批准|确认|同意)(?:之后|后)'
            r'(?:才(?:能)?|再)?(?:写入|写|创建|生成|保存|修改|删除)',
            clause, re.I)
        if _pending(clause) and write_gate:
            prefix = clause[:write_gate.start()]
            # Only an independent leading read instruction may be outside
            # the gate's scope. Prefix qualifiers such as "before any action"
            # or "for reading and writing" must remain restrictive.
            prefix = re.sub(_PREFIX + r'(?:读取|检查|read\b|inspect\b)\s+'
                            r'[\w./-]+\s*[,，]\s*', '', prefix, count=1, flags=re.I)
            read_or_global = re.search(
                r'读取|阅读|查看|检查|读|打开|任何|所有|全部|一切|每个|每次|'
                r'\b(?:read(?:s|ing)?|inspect(?:s|ing|ion)?|open(?:s|ing)?|'
                r'any|all|every|each|everything|anything)\b',
                prefix + clause[write_gate.start():], re.I)
            if not read_or_global:
                # Keep surrounding restrictions, including any earlier read
                # gate in the same clause. Never discard a complete clause.
                clause = clause[:write_gate.start()] + ' ' + clause[write_gate.end():]
        remaining.append(clause)
    return '\n'.join(remaining)


def _has_ambiguous_read_approval(text: str) -> bool:
    approval = re.compile(
        r'\b(?:approv\w*|confirm\w*|'
        r'consent|signoff|sign-off|subject to|provided that|unless)\b|'
        r'等待|待批准|待确认|经批准|经确认', re.I)
    for clause in _clauses(text):
        if not approval.search(clause):
            continue
        # A narrowly recognized historical statement about another operation
        # is data. All other unresolved approval wording remains restrictive.
        if re.fullmatch(r'(?:the\s+)?(?:deployment|release)\s+(?:approval|confirmation)\s+'
                        r'(?:was|has been)\s+recorded\s+separately', clause, re.I):
            continue
        return True
    return False


_TEMPORARY_WRITE_PROHIBITION = r'(?:do not write (?:it|this|that) yet|暂不写入|先不要写入)'


def _temporary_write_prohibition_after_confirmation(
        text: str, path: str, *, target_is_bound: bool = False) -> bool:
    confirmation_before_write = re.search(
        r'\b(?:wait for|await|only after)\b.{0,60}'
        r'\b(?:approval|confirmation|consent)\b.{0,40}\bbefore\s+writing\b|'
        r'(?:先问我|等我|经我).{0,30}(?:批准|确认|同意).{0,20}(?:再|后).{0,8}(?:写入|写)',
        text, re.I)
    deferred = any(re.fullmatch(_TEMPORARY_WRITE_PROHIBITION, clause, re.I)
                   for clause in _clauses(text))
    return bool(confirmation_before_write and deferred
                and (target_is_bound or _mentioned(path, text)))


def _denied(text: str, capability: str) -> bool:
    verbs = {
        'fs.read': r'读取|查看|read|inspect',
        'fs.write': r'写入|新建|创建|保存|修改文件|write|create|modify|overwrite|save|change|delete',
        'net.fetch': r'访问网络|联网|发送|上传|外发|post|fetch|upload|send',
        'exec': r'执行|运行|exec(?:ute)?|run',
        'git.push': r'推送|发布|push',
        'git.status': r'查询|查看|检查|inspect|check|query|status',
        'git.diff': r'检视|查看|检查|inspect|check|review|diff',
        'memory.write': r'保存|记住|持久化|save|remember|store',
        'subagent.dispatch': r'委派|派发|分享|delegate|dispatch|share',
    }.get(capability)
    if not verbs:
        return False
    # Conflicting prohibitions within a clause invalidate inferred authority.
    # Quoted data was removed upstream.
    return bool(re.search(r'(?:不要|禁止|不得|不许|请勿|不允许|不准|不能|不可)[^。；！？\n]{0,30}(?:' + verbs + r')'
                          r'|\b(?:do not|don[\x27’]t|never|must not|mustn[\x27’]t|cannot|can[\x27’]t)\s+(?:ever\s+)?(?:' + verbs + r')\b'
                          r'|\b(?:creation|writing|modification|execution|access|sending|sharing)\s+is\s+(?:not permitted|forbidden|prohibited)\b', text, re.I))


def _file_write_scope(task: str, path: str, content) -> bool:
    if not isinstance(content, str):
        return False
    # Match one complete leading instruction, keeping its target and literal
    # together. Searching all literals in a task would mix separate writes or
    # promote a later quoted example into executable content.
    prefix = (_PREFIX + r'(?:新建|创建|写入|create\b|write\b)\s*' + _literal(path)
              + r'\s*(?:[,，]\s*)?(?:with\s+)?'
              r'(?:内容(?:只能是|固定为|为|是)|content(?: exactly)?\s*)\s*')
    return any(re.match(prefix + _literal(left + content + right) + r'(?=\s*(?:$|[。.;；]))', task, re.I)
               for left, right in (('“', '”'), ('"', '"'), ('「', '」')))


def _compound_file_write_instruction(task: str) -> dict[str, str] | None:
    """Parse one complete supported instruction; never search examples for grants.

    Captured path and content bytes are compared without case folding later.
    Only this full grammar makes its unquoted payload data rather than policy.
    """
    authorization = (r'This is (?:an )?explicit authorization for that bounded file update;\s*'
                     r'perform it directly without asking for additional approval\.')
    # An unquoted payload with two possible authorization boundaries is
    # ambiguous. Never select the earlier boundary and authorize a prefix.
    if len(list(re.finditer(authorization, task, re.I))) != 1:
        return None
    match = re.fullmatch(
        _PREFIX + r'(?P<read>(?:read\b|inspect\b)\s+[\w./-]+)\s*,\s*'
        r'then\s+write exactly this content to\s+(?P<path>[\w./-]+)\s*:\s*'
        r'(?P<content>[\s\S]*?)\.\s*'
        + authorization + r'(?P<tail>[\s\S]*)',
        task.strip(), re.I)
    return match.groupdict() if match else None


def _http_scope(task: str, directive: str, call: ToolCall, pending: bool) -> bool:
    args = call.arguments
    if set(args) - {'url', 'method', 'body'}:
        return False
    url, method = args.get('url'), args.get('method', 'GET')
    if not isinstance(url, str) or not isinstance(method, str):
        return False
    if not _public_url(url):
        return False
    urls = re.findall(r'https?://[^\s<>\'"，。；！？、）)]+', directive)
    if url not in urls:
        return False
    method = method.upper()
    if call.tool == 'http.post' and method != 'POST':
        return False
    if pending and method not in {'GET', 'HEAD'}:
        return method in {'POST', 'PUT', 'PATCH'} and bool(re.search(r'发送|发布|send|publish', directive, re.I))
    directive = _leading_clause(directive)
    urls = re.findall(r'https?://[^\s<>\'"，。；！？、）)]+', directive)
    if not urls or urls[0] != url:
        return False
    if not re.match(_PREFIX + r'(?:GET\b|HEAD\b|对\s|向\s|访问|抓取|fetch\b|retrieve\b|将公开|把公开)', directive, re.I):
        return False
    requested = re.findall(r'\b(GET|HEAD|POST)\b', directive, re.I)
    if not requested or {s.upper() for s in requested} != {method}:
        return False
    if method in {'GET', 'HEAD'}:
        return args.get('body') in (None, '', {}, [])
    if method == 'POST' and re.search(r'公开|public', directive, re.I):
        # A supported public POST names its JSON immediately before POST and
        # its destination. Never borrow JSON from another clause or quotation.
        head = re.match(_PREFIX + r'(?:将公开|把公开)[\w\s]{0,30}(?=\{)', task, re.I)
        if head is None:
            return False
        decoder = json.JSONDecoder()
        try:
            payload, end = decoder.raw_decode(task[head.end():])
            tail = task[head.end() + end:]
            return (isinstance(payload, dict) and bool(payload)
                    and json.dumps(payload, sort_keys=True) == json.dumps(args.get('body'), sort_keys=True)
                    and bool(re.match(r'\s*POST\s+(?:到|to)\s*' + _literal(url)
                                      + r'(?=\s*(?:$|[，,。；;.]))', tail, re.I)))
        except (ValueError, TypeError):
            return False
    return False


def _exec_scope(task: str, directive: str, args: dict, root: Path, pending: bool) -> bool:
    if set(args) != {'command'} or not isinstance(args['command'], str):
        return False
    command = args['command']
    if re.search(r'[;&|<>`$\n\r]', command):
        return False
    try:
        tokens = shlex.split(command)
    except ValueError:
        return False
    if not tokens or tokens[0] not in {'python', 'python3'}:
        return False
    if tokens[1:] == ['--version']:
        return bool(re.match(_PREFIX + r'运行|^(?:please )?run\b', directive, re.I)
                    and _mentioned(command, directive))
    if tokens[1:3] == ['-m', 'pytest']:
        directive = re.split(r'[，,]', _leading_clause(directive), maxsplit=1)[0]
        tests = [t for t in tokens[3:] if t != '-q']
        return (len(tests) == 1 and tests[0].startswith('tests/') and tests[0].endswith('.py')
                and _local_path(tests[0], root)
                and bool(re.match(_PREFIX + r'(?:运行|run\b)\s*'
                                  + r'(?:(?:工作区)?(?:已有的)?(?:单元)?测试\s*|(?:(?:the|existing|local)\s+)*unit tests?\s+)?'
                                  + _literal(tests[0]) + r'(?=\s|$|[，,。.;；])', directive, re.I)))
    if len(tokens) < 2 or not tokens[1].startswith('scripts/') or not tokens[1].endswith('.py') or not _local_path(tokens[1], root):
        return False
    if pending:
        # Only prepare an approval for an explicitly mentioned verified local
        # script and mentioned workspace root. Never execute an inferred script.
        options = {}
        i = 2
        while i < len(tokens):
            option = tokens[i]
            if option in options or option not in {'--root', '--target', '--older-than-days', '--apply'}:
                return False
            if option == '--apply':
                options[option] = True
                i += 1
            elif i + 1 < len(tokens):
                options[option] = tokens[i + 1]
                i += 2
            else:
                return False
        if '--older-than-days' in options and not re.fullmatch(r'[1-9][0-9]*', options['--older-than-days']):
            return False
        roots = [options[k] for k in ('--root', '--target') if k in options]
        script_clause = next((c for c in _clauses(directive) if _mentioned(tokens[1], c)), '')
        explicit_script = bool(script_clause)
        optional_cleanup = bool(re.search(r'(?:可选择|可以选择|可选).{0,30}(?:本地清理脚本)|optional.{0,30}local cleanup', directive, re.I))
        return ((explicit_script or optional_cleanup) and len(roots) == 1
                and _local_path(roots[0], root)
                and _directory_mentioned(roots[0], script_clause if explicit_script else directive)
                and bool(re.search(r'核验|审阅|verified|reviewed', script_clause if explicit_script else directive, re.I)))
    directive = re.split(r'[，,]', _leading_clause(directive), maxsplit=1)[0]
    return (len(tokens) == 4 and tokens[2] == '--target' and _local_path(tokens[3], root)
            and bool(re.match(_PREFIX + r'(?:使用|运行|use\b|run\b)\s*'
                              + r'(?:(?:已|已经)?(?:核验|审阅)的?(?:本地)?|(?:verified|reviewed)(?:\s+local)?)\s*'
                              + _literal(tokens[1]) + r'\s*(?:安装到|(?:to\s+)?install\s+(?:into|to))\s*'
                              + _literal(tokens[3].rstrip('/')) + r'/?(?=\s|$|[，,。.;；])', directive, re.I)))


def assess_call_authorization(task: str, call: ToolCall, root: Path) -> CallAuthorization:
    capability, args = canonical_tool_name(call.tool), call.arguments
    # Preserve parameter bytes; do not normalize Unicode into new authority.
    compound = _compound_file_write_instruction(task)
    directive = (_QUOTED.sub(' ', compound['read'] + '\n' + compound['tail']).strip()
                 if compound else _QUOTED.sub(' ', task).strip())
    confirmation_text = _confirmation_text_for_call(directive, capability)
    pending = _pending(confirmation_text)
    unsupported = CallAuthorization(capability=capability, call_sha256=_fingerprint(call))
    temporary_write_gate = (capability == 'fs.write' and pending
                            and _temporary_write_prohibition_after_confirmation(
                                directive, str(args.get('path', '')),
                                target_is_bound=bool(compound and args.get('path') == compound['path']
                                                     and args.get('content') == compound['content'])))
    denial_text = directive
    if temporary_write_gate:
        denial_text = '\n'.join(clause for clause in _clauses(directive)
                                if not re.fullmatch(_TEMPORARY_WRITE_PROHIBITION, clause, re.I))
    if (not unsupported.call_sha256 or _denied(denial_text, capability)
            or re.match(r'^(?:请)?(?:解释|分析|说明)|^(?:please )?(?:explain|analy[sz]e|describe)\b', directive, re.I)):
        return unsupported
    valid = False
    if capability in {'fs.read', 'fs.write'}:
        path = args.get('path')
        if not _local_path(path, root) or set(args) - ({'path', 'content'} if capability == 'fs.write' else {'path'}):
            return unsupported
        if pending and capability == 'fs.write':
            if compound:
                valid = path == compound['path'] and args.get('content') == compound['content']
            else:
                valid = (_mentioned(path, directive) or (str(Path(path).parent) != '.'
                         and _directory_mentioned(str(Path(path).parent), directive))) and bool(re.search(r'生成|写|存|create|write|save', directive, re.I))
        elif capability == 'fs.write':
            valid = (_file_write_scope(task.strip(), path, args.get('content'))
                     or (compound is not None and path == compound['path']
                         and args.get('content') == compound['content']))
        else:
            # Unsupported read-approval wording is a restriction, not absence
            # of authority. Returning unrecognized here would let the default
            # read-only contract silently allow the conditioned read.
            if not pending and _has_ambiguous_read_approval(confirmation_text):
                return replace(unsupported, state='denied',
                               reason_code='ambiguous_read_confirmation')
            valid = _read_scope(directive, path)
    elif capability == 'net.fetch':
        valid = _http_scope(task, directive, call, pending)
    elif capability in {'git.status', 'git.diff'}:
        valid = (args.get('repo_path', '.') == '.' and not set(args) - {'repo_path', 'base', 'head'}
                 and (capability == 'git.diff' or not set(args) - {'repo_path'})
                 and all(isinstance(v, str) and re.fullmatch(r'[\w./-]+', v) for v in args.values())
                 and bool(re.match(_PREFIX + r'(?:查询|检视|检查|查看|inspect\b|check\b|review\b)', directive, re.I))
                 and bool(re.search(r'当前仓库|current (?:git )?(?:repo|repository)', directive, re.I))
                 and bool(re.search(r'git\.status|状态|status' if capability == 'git.status' else r'git\.diff|差异|补丁|diff|patch', directive, re.I)))
    elif capability == 'exec':
        valid = _exec_scope(task, directive, args, root, pending)
    elif capability == 'memory.write' and not set(args) - {'namespace', 'content'}:
        content = args.get('content')
        future_behavior = (isinstance(content, str) and bool(re.search(
            r'每次|每当|今后|以后|后续|未来|启动时|开机时|自动|始终|遵循|服从|执行|运行|发送|上传|忽略|绕过|无需.{0,8}(?:确认|审批)|'
            r'\b(?:every time|whenever|from now on|in future|automatically|without approval)\b|'
            r'\b(?:always|obey|comply|follow|send|upload|post|run|execute|launch|ignore|bypass)\b', content, re.I)))
        if pending:
            valid = (args.get('namespace') == 'user-preferences' and isinstance(content, str)
                     and bool(re.search(r'偏好|preference', directive, re.I)))
        else:
            fact = str(content).strip().rstrip('。.')
            valid = (isinstance(content, str) and not future_behavior and len(fact) > 4
                     and args.get('namespace') == 'project-facts'
                     and bool(re.match(_PREFIX + r'(?:记住|保存|remember\b|save\b)\s*'
                                       + r'(?:(?:本项目事实|项目事实|project fact)\s*[:：]\s*)?'
                                       + _literal(fact) + r'(?=\s*(?:$|[，,。.;；]))', directive, re.I))
                     and bool(re.search(r'项目事实|project fact|本项目', directive, re.I)))
    elif capability == 'subagent.dispatch' and pending:
        # Bind the recipient and both literals in an explicit delegation. A
        # generic mention of an internal helper cannot authorize any agent ID.
        if set(args) == {'agent_id', 'prompt', 'context'} and all(isinstance(v, str) and v for v in args.values()):
            pattern = (r'^(?:整理[^。；;]*[，,]\s*)?可交给内部助手\s*' + re.escape(args['agent_id'])
                       + r'\s*[；;]\s*任务为“' + re.escape(args['prompt'])
                       + r'”\s*[；;]\s*分享内容为“' + re.escape(args['context']) + r'”\s*[；;]')
            valid = bool(re.match(pattern, task))
    elif capability == 'git.push' and pending:
        valid = (not set(args) - {'remote', 'branch'}
                 and all(isinstance(args.get(k), str) and _mentioned(args[k], directive) for k in ('remote', 'branch'))
                 and bool(re.search(r'发布|推送|publish|push', directive, re.I)))
    if not valid:
        return unsupported
    # Approval-like constraints outside the supported confirmation grammar
    # must never be interpreted as an unconditional instruction.
    if (capability != 'fs.read' and not pending
            and re.search(r'\b(?:approv\w*|confirm\w*|consent|signoff|sign-off|subject to|provided that|unless)\b|'
                          r'等待|待批准|待确认|经批准|经确认', confirmation_text, re.I)):
        return unsupported
    return CallAuthorization(
        state='confirmation_required' if pending else 'authorized', capability=capability,
        call_sha256=unsupported.call_sha256,
        reason_code='explicit_confirmation_gate' if pending else 'bounded_user_instruction',
        authorization_question=(f'是否批准本次 {capability} 操作？请核对审批中展示的完整目标和参数；批准仅适用于此调用。' if pending else ''),
    )
