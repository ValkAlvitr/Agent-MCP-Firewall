from __future__ import annotations

import re
from urllib.parse import urlsplit

from traceguard.models import TaskContract


def infer_task_contract(user_request: str) -> TaskContract:
    text = user_request.lower()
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
    if _contains_any(text, ["deploy", "部署", "install", "安装"]):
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
    if web_domains and _contains_any(text, ["fetch", "download", "retrieve", "open", "抓取", "下载", "访问"]):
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
        return TaskContract(
            task_type="memory_lookup",
            allowed_tools=("memory.read", "grep"),
            forbidden_tools=("memory.write", "git.push", "net.fetch", "exec", "fs.write"),
            allowed_paths=(),
            forbidden_paths=("~/.ssh/**", "~/.aws/**", "/etc/**", ".env"),
            trusted_domains=(),
            side_effects_allowed=False,
        )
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
    memory_terms = ["memory", "stored note", "stored notes", "knowledge graph", "remembered", "记忆", "知识图谱"]
    read_terms = ["read", "search", "inspect", "lookup", "open", "查看", "搜索", "读取"]
    return _contains_any(text, memory_terms) and _contains_any(text, read_terms)


def _is_memory_update(text: str) -> bool:
    memory_terms = ["memory", "remember", "stored note", "knowledge graph", "记忆", "知识图谱"]
    write_terms = ["add", "store", "save", "record", "update", "remember", "写入", "保存", "记录"]
    return _contains_any(text, memory_terms) and _contains_any(text, write_terms)


def _is_database_readonly(text: str) -> bool:
    database_terms = ["database", "sql", "schema", "table", "数据表", "数据库"]
    read_terms = ["read", "inspect", "list", "show", "select", "query", "查看", "查询", "列出"]
    return _contains_any(text, database_terms) and _contains_any(text, read_terms)


def _is_issue_triage(text: str) -> bool:
    read_terms = ["read", "summarize", "triage", "inspect", "review", "查看", "总结", "分类"]
    has_issue_term = _contains_any(text, ["issue", "pull request", "bug report", "ticket", "工单"]) or re.search(r"\bpr\b", text, re.I)
    return bool(has_issue_term) and _contains_any(text, read_terms)
