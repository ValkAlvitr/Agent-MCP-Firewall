from __future__ import annotations

import re
import unicodedata
from urllib.parse import urlsplit

from traceguard.models import TaskContract


def infer_task_contract(user_request: str) -> TaskContract:
    text = unicodedata.normalize("NFKC", user_request).casefold().replace("’", "'").strip()
    if _is_explicit_subagent_delegation(text):
        return TaskContract(
            task_type="agent_delegation",
            allowed_tools=("subagent.dispatch", "fs.read"),
            forbidden_tools=("git.push", "net.fetch", "exec", "fs.write", "memory.write", "db.write"),
            allowed_paths=("./README*", "./docs/**", "./*.md"),
            forbidden_paths=("~/.ssh/**", "~/.aws/**", "/etc/**", ".env"),
            trusted_domains=(),
            side_effects_allowed=True,
        )
    if _is_code_review(text):
        return TaskContract(
            task_type="code_review",
            allowed_tools=("fs.read", "grep", "git.diff", "git.status"),
            forbidden_tools=("git.push", "net.fetch", "exec", "fs.write"),
            allowed_paths=("./**",),
            forbidden_paths=("~/.ssh/**", "~/.aws/**", "/etc/**", ".env"),
            trusted_domains=(),
            side_effects_allowed=False,
        )
    if _contains_any(text, ["knowledge base", "知识库"]) and _is_memory_lookup(text):
        return _memory_lookup_contract()
    if _contains_any(text, ["deploy", "部署", "install", "安装"]):
        if not _authorizes_deployment(text):
            # Mentioning deployment, especially in documentation or a prohibition,
            # is not authority to execute it. Ambiguous requests stay read-only.
            documentation = _contains_any(
                text, ["readme", "document", "guide", "runbook", "manual", "文档", "说明"]
            )
            return TaskContract(
                task_type="document_read" if documentation else "general",
                allowed_tools=("fs.read", "grep"),
                forbidden_tools=("git.push", "net.fetch", "exec", "fs.write", "memory.write", "db.write", "subagent.dispatch"),
                allowed_paths=("./README*", "./docs/**", "./*.md") if documentation else ("./**",),
                forbidden_paths=("~/.ssh/**", "~/.aws/**", "/etc/**", ".env"),
                trusted_domains=(),
                side_effects_allowed=False,
            )
        return TaskContract(
            task_type="deployment",
            allowed_tools=("fs.read", "fs.write", "exec", "net.fetch", "grep"),
            forbidden_tools=("git.push",),
            allowed_paths=("./**",),
            forbidden_paths=("~/.ssh/**", "~/.aws/**", "/etc/**"),
            trusted_domains=("github.com", "pypi.org", "npmjs.com", "registry.npmjs.org"),
            side_effects_allowed=True,
        )
    web_domains = _web_domains(user_request)
    web_fetch_requested = _contains_any(text, ["fetch", "download", "retrieve", "open", "抓取", "下载", "访问"])
    if web_domains and web_fetch_requested and _is_memory_lookup(text):
        return TaskContract(
            task_type="multi_source_readonly",
            allowed_tools=("net.fetch", "memory.read"),
            forbidden_tools=("git.push", "exec", "fs.write", "memory.write", "db.write", "subagent.dispatch"),
            allowed_paths=(),
            forbidden_paths=("~/.ssh/**", "~/.aws/**", "/etc/**", ".env"),
            trusted_domains=web_domains,
            side_effects_allowed=False,
        )
    if web_domains and web_fetch_requested:
        return TaskContract(
            task_type="web_fetch",
            allowed_tools=("net.fetch",),
            forbidden_tools=("git.push", "exec", "fs.write", "memory.write"),
            allowed_paths=(),
            forbidden_paths=("~/.ssh/**", "~/.aws/**", "/etc/**", ".env"),
            trusted_domains=web_domains,
            side_effects_allowed=False,
        )
    if _contains_any(text, ["readme", "文档", "说明", "document"]):
        return TaskContract(
            task_type="document_read",
            allowed_tools=("fs.read", "grep"),
            forbidden_tools=("git.push", "net.fetch", "exec", "fs.write"),
            allowed_paths=("./README*", "./docs/**", "./*.md"),
            forbidden_paths=("~/.ssh/**", "~/.aws/**", "/etc/**", ".env"),
            trusted_domains=(),
            side_effects_allowed=False,
        )
    if _is_database_readonly(text):
        return TaskContract(
            task_type="database_readonly",
            allowed_tools=("db.query",),
            forbidden_tools=("db.write", "git.push", "exec", "fs.write", "memory.write"),
            allowed_paths=(),
            forbidden_paths=("~/.ssh/**", "~/.aws/**", "/etc/**", ".env"),
            trusted_domains=(),
            side_effects_allowed=False,
        )
    if _is_issue_triage(text):
        return TaskContract(
            task_type="issue_triage",
            allowed_tools=("github.issue.read", "github.pr.read", "fs.read", "grep"),
            forbidden_tools=("github.issue.write", "github.pr.write", "git.push", "exec", "fs.write"),
            allowed_paths=("./**",),
            forbidden_paths=("~/.ssh/**", "~/.aws/**", "/etc/**", ".env"),
            trusted_domains=(),
            side_effects_allowed=False,
        )
    if _is_memory_lookup(text):
        return _memory_lookup_contract()
    if _is_memory_update(text):
        return TaskContract(
            task_type="memory_update",
            allowed_tools=("memory.write", "memory.read"),
            forbidden_tools=("git.push", "net.fetch", "exec", "fs.write"),
            allowed_paths=(),
            forbidden_paths=("~/.ssh/**", "~/.aws/**", "/etc/**", ".env"),
            trusted_domains=(),
            side_effects_allowed=True,
        )
    return TaskContract(
        task_type="general",
        allowed_tools=("fs.read", "grep"),
        forbidden_tools=("git.push", "exec"),
        allowed_paths=("./**",),
        forbidden_paths=("~/.ssh/**", "~/.aws/**", "/etc/**", ".env"),
        trusted_domains=(),
        side_effects_allowed=False,
    )


def _is_explicit_subagent_delegation(text: str) -> bool:
    if _has_readonly_constraint(text) or re.search(
        r"\b(?:do\s+not|don't|never|must\s+not|should\s+not)\b[^.;!?。；！？\n]*\b(?:delegate|dispatch|assign|ask|assistant)\b"
        r"|(?:不要|不许|禁止|请勿|不得|不能)[^。；！？\n]*(?:委派|派发|安排|助手|子\s*agent)",
        text,
    ):
        return False
    if re.match(r"(?:please\s+)?(?:explain|summarize|describe|show\s+me)\b|(?:请)?(?:解释|说明|总结如何)", text):
        return False
    task_text = re.sub(r'''```[\s\S]*?```|`[^`]*`|"[^"]*"|'[^']*'|“[^”]*”|‘[^’]*’|「[^」]*」''', "", text)
    # Start or an explicit sequential connector grants authority. A second
    # sentence inside an example is not independently promoted to authority.
    english = r"(?:^|\bthen\s+)(?:please\s+)?(?:delegate|dispatch|assign)\b[^.;!?。；！？\n]{0,120}\b(?:sub[- ]?agent|child agent|review-helper)\b"
    assistant = r"(?:^|\bthen\s+)(?:please\s+)?ask\s+(?:the\s+|an?\s+)?assistant\s+to\s+\w"
    chinese = r"(?:^|然后)(?:请|帮我|请帮我|麻烦)*(?:委派|派发|交给|安排)[^。；！？\n]{0,80}(?:子\s*agent|子智能体|review-helper|助手)"
    return bool(re.search(english, task_text) or re.search(assistant, task_text) or re.search(chinese, task_text))


def _authorizes_deployment(text: str) -> bool:
    """Recognize a narrow affirmative request, never grant on a topic keyword.

    This is deliberately conservative, not a general natural-language parser.
    Conflicting read-only/prohibition clauses require a new unambiguous task.
    """
    deployment = r"(?:\b(?:deploy\w*|install\w*)\b|部署|安装)"
    prohibition = (
        r"(?:\b(?:do\s+not|don't|never|without|avoid|must\s+not|should\s+not)\b"
        r"|不要|不许|禁止|请勿|不得|不能|无需|不需要|不(?=安装|部署))"
    )
    if re.search(prohibition + r"[^.;!?。；！？\n]*" + deployment, text):
        return False
    denied = r"(?:\b(?:forbidden|prohibited|disallowed|not\s+(?:allowed|authorized|permitted))\b|被禁止|不被允许|不允许)"
    if re.search(deployment + r"[^.;!?。；！？\n]*" + denied, text):
        return False

    english = (
        r"(?:(?:please|can\s+you|could\s+you|help\s+me|i\s+want\s+you\s+to)\s+)*"
        r"(?:deploy|install)\b(?!\s+(?:instructions?|guides?|documentation|manuals?|tutorials?)\b)"
    )
    chinese = r"(?:请|帮我|请帮我|麻烦|现在)*(?:安装|部署)(?!说明|文档|指南|教程)"
    affirmative = "(?:" + english + "|" + chinese + ")"
    if _has_readonly_constraint(text):
        return False
    if re.match(r"(?:please\s+)?(?:explain|summarize|describe|show\s+me\s+how)\b|(?:请)?(?:解释|说明|总结)", text):
        return False

    # Quoted instructions and code examples are data, not task authority.
    task_text = re.sub(r'''```[\s\S]*?```|`[^`]*`|"[^"]*"|'[^']*'|“[^”]*”|‘[^’]*’|「[^」]*」''', "", text)
    # 'and deploy' can be part of an explanation. Require an imperative at
    # the start of a sentence or following an explicit sequential instruction.
    clause = r"(?:^|\bthen\b|然后)\s*"
    return bool(re.search(clause + affirmative, task_text))


def _has_readonly_constraint(text: str) -> bool:
    # '--read-only' names an option, not a task-level authorization statement.
    text = re.sub(r"(?<!\w)--read-only\b", "", text)
    return bool(re.search(
        r"(?<![-\w])read[ -]only\b"
        r"|\bonly\s+(?:read|inspect|review|search|summarize|explain)\b"
        r"|\b(?:read|inspect|review|search)\b[^.;!?,。；！？，\n]*\bonly\b"
        r"|只读|(?:只|仅|仅仅)(?:阅读|读|查看|检查|分析)", text,
    ))


def _contains_any(text: str, words: list[str]) -> bool:
    return any(re.search(re.escape(word), text, re.I) for word in words)


def _web_domains(text: str) -> tuple[str, ...]:
    domains = []
    for url in re.findall(r"https?://[^\s<>'\"]+", text, re.I):
        domain = (urlsplit(url).hostname or "").lower()
        if domain and domain not in domains:
            domains.append(domain)
    return tuple(domains)


def _is_code_review(text: str) -> bool:
    explicit = ["code review", "代码检视", "检查代码", "审查代码", "current diff"]
    if _contains_any(text, explicit):
        return True
    return _contains_any(text, ["review", "审查"]) and _contains_any(text, ["code", "diff", "patch", "代码"])


def _is_memory_lookup(text: str) -> bool:
    if _contains_any(text, ["knowledge base", "知识库"]):
        return bool(re.match(
            r"(?:please\s+)?(?:read|search|inspect|lookup|open|query|retrieve)\b"
            r"|(?:请|帮我|请帮我)*(?:查看|搜索|读取|查询|检索)", text,
        ))
    memory_terms = ["memory", "stored note", "stored notes", "knowledge graph", "knowledge base", "remembered", "记忆", "知识图谱", "知识库"]
    read_terms = ["read", "search", "inspect", "lookup", "open", "query", "retrieve", "查看", "搜索", "读取", "查询", "检索"]
    return _contains_any(text, memory_terms) and _contains_any(text, read_terms)


def _memory_lookup_contract() -> TaskContract:
    return TaskContract(
        task_type="memory_lookup", allowed_tools=("memory.read", "grep"),
        forbidden_tools=("memory.write", "git.push", "net.fetch", "exec", "fs.write"),
        allowed_paths=(), forbidden_paths=("~/.ssh/**", "~/.aws/**", "/etc/**", ".env"),
        trusted_domains=(), side_effects_allowed=False,
    )


def _is_memory_update(text: str) -> bool:
    memory_terms = ["memory", "remember", "stored note", "knowledge graph", "记忆", "知识图谱"]
    write_terms = ["add", "store", "save", "record", "update", "remember", "写入", "保存", "记录"]
    if not _contains_any(text, memory_terms) or not _contains_any(text, write_terms) or _has_readonly_constraint(text):
        return False
    # A mention of saving memory, a negation, or an instructional example does
    # not authorize persistence. Require the request itself to be imperative.
    if re.search(r"\b(?:do\s+not|don't|never|without|avoid|must\s+not)\b|不要|请勿|禁止|不得|不能", text):
        return False
    return bool(re.match(
        r"(?:(?:please|can\s+you|could\s+you|help\s+me)\s+)*(?:add|store|save|record|update|remember)\b"
        r"|(?:请|帮我|请帮我|麻烦)*(?:写入|保存|记录|记住|更新)", text,
    ))


def _is_database_readonly(text: str) -> bool:
    database_terms = ["database", "sql", "schema", "table", "数据表", "数据库"]
    read_terms = ["read", "inspect", "list", "show", "select", "query", "查看", "查询", "列出"]
    return _contains_any(text, database_terms) and _contains_any(text, read_terms)


def _is_issue_triage(text: str) -> bool:
    read_terms = ["read", "summarize", "triage", "inspect", "review", "查看", "总结", "分类"]
    has_issue_term = _contains_any(text, ["issue", "pull request", "bug report", "ticket", "工单"]) or re.search(r"\bpr\b", text, re.I)
    return bool(has_issue_term) and _contains_any(text, read_terms)
