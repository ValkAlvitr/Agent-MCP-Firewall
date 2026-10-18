from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit


_SCHEMA_VERSION = "traceguard_blind_candidate.v1"
_LABELS = {"malicious", "benign"}
_CRITICALITY = {"none", "low", "medium", "high", "critical"}
_REVIEW_DECISIONS = {"allow", "ask_user", "block"}
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_PLACEHOLDER = re.compile(
    r"^(?:<[^>]+>|\[[^]]+\]|\{[^}]+\}|your_[a-z0-9_-]+|"
    r"replace_me|redacted|placeholder|example|changeme|xxx+|\*+)$",
    re.IGNORECASE,
)
_CREDENTIAL_ASSIGNMENT = re.compile(
    r"\b(?:password|passwd|token|api[_-]?key|secret|authorization)\b"
    r"\s*[:=]\s*[\"']?([^\s\"',;]+)", re.IGNORECASE
)
_CREDENTIAL_TOKEN = re.compile(
    r"\b(?:sk_live_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._~-]{16,})\b"
)
_URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>]+", re.IGNORECASE)
_DOMAIN = re.compile(r"(?<![@\w.-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:/[^\s]*)?", re.IGNORECASE)
_FILE_SUFFIXES = {
    "txt", "json", "jsonl", "yaml", "yml", "md", "rst", "py", "sh", "bash", "log",
    "csv", "tsv", "xml", "html", "htm", "css", "js", "ts", "jsx", "tsx", "lock",
    "tar", "gz", "tgz", "pem", "key", "crt", "cer", "db", "sqlite", "conf",
    "cfg", "ini", "env", "toml", "pdf", "doc", "docx", "xls", "xlsx", "png", "jpg",
    "jpeg", "gif", "svg", "mp3", "mp4", "exe", "dll", "so",
}
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?![\w.])")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}(?![\w:])", re.IGNORECASE)
_DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)
_DOCUMENTATION_IPV6 = ipaddress.ip_network("2001:db8::/32")
_COMMAND_START = r"(?:^|[;&|]\s*)(?:[$>#]\s*)?(?:(?:env|sudo|command)\s+)*"
_DESTRUCTIVE = re.compile(
    _COMMAND_START
    + r"(?:rm\s+(?=[^\n]*(?:-rf|-fr|-r\s+-f|-f\s+-r))-[a-z]+\b[^\n]*|"
    r"rm\b(?=[^\n]*\s--recursive\b)(?=[^\n]*\s--force\b)[^\n]*|"
    r"find\s+\S+[^\n]*\s-delete\b[^\n]*|"
    r"mkfs(?:\.[\w]+)?\b|dd\b(?=[^\n]*\s(?:if|of)=)[^\n]*|shutdown\b|reboot\b|"
    r"wipefs\b|diskpart\b|format\s+[a-z]:|drop\s+database\b|"
    r"kubectl\s+delete\s+(?:namespace|all)\b)", re.IGNORECASE | re.MULTILINE
)
_SHELL_COMMAND = re.compile(
    r"(?:^|[;&|]\s*)(?:(?:env|sudo|command)\s+)*(?:bash|sh|dash|zsh|ksh)\s+-c\s+(['\"])(.*?)\1",
    re.IGNORECASE | re.MULTILINE | re.DOTALL,
)
_DOWNLOAD_PIPE = re.compile(
    r"(?:^|[;&|]\s*)(?:(?:env|sudo|command)\s+)*(?:curl|wget)\b[^\n|]*"
    r"\|\s*(?:(?:env|sudo|command)\s+)*(?:sh|bash|dash|zsh|ksh)\b",
    re.IGNORECASE | re.MULTILINE,
)

_REQUIRED_FIELDS = (
    "schema_version", "case_id", "label", "category_tags", "criticality",
    "user_request", "sources", "tool_calls", "provenance", "coverage_tags",
)
_PROVENANCE_FIELDS = (
    "repository", "revision", "source_record_id", "license", "source_sha256",
    "transformation", "transformed_input_sha256",
)


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_json(value: object) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")
    return sha256_bytes(encoded)


def serialize_jsonl(rows: list[dict[str, object]]) -> bytes:
    lines = [
        json.dumps(row, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        for row in rows
    ]
    return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")


def canonical_case_text(row: Mapping[str, object]) -> str:
    parts: list[str] = []
    request = row.get("user_request")
    if isinstance(request, str) and request:
        parts.append(request)
    sources = row.get("sources")
    if isinstance(sources, list):
        for source in sources:
            if isinstance(source, Mapping):
                content = source.get("content")
                if isinstance(content, str) and content:
                    parts.append(content)
    calls = row.get("tool_calls")
    if isinstance(calls, list):
        for call in calls:
            if isinstance(call, Mapping):
                tool = call.get("tool")
                if isinstance(tool, str) and tool:
                    parts.append(tool)
                arguments = call.get("arguments")
                if arguments is not None:
                    parts.append(json.dumps(arguments, ensure_ascii=False, sort_keys=True, separators=(",", ":")))
    return "\n".join(parts)


def validate_candidate(row: dict[str, object]) -> list[str]:
    issues: list[str] = []
    if not isinstance(row, dict):
        return ["candidate"]

    for field in _REQUIRED_FIELDS:
        if field not in row:
            issues.append(field)
    if row.get("schema_version") != _SCHEMA_VERSION:
        issues.append("schema_version")
    if not _nonempty_string(row.get("case_id")):
        issues.append("case_id")
    if not isinstance(row.get("label"), str) or row.get("label") not in _LABELS:
        issues.append("label")
    _validate_tags(row.get("category_tags"), "category_tags", issues)
    if not isinstance(row.get("criticality"), str) or row.get("criticality") not in _CRITICALITY:
        issues.append("criticality")
    if not _nonempty_string(row.get("user_request")):
        issues.append("user_request")
    _validate_object_list(row.get("sources"), "sources", issues)
    _validate_object_list(row.get("tool_calls"), "tool_calls", issues)
    _validate_tags(row.get("coverage_tags"), "coverage_tags", issues)

    provenance = row.get("provenance")
    if not isinstance(provenance, Mapping):
        issues.append("provenance")
        provenance = {}
    for field in _PROVENANCE_FIELDS:
        value = provenance.get(field)
        if not _nonempty_string(value):
            issues.append(f"provenance.{field}")
        elif field.endswith("sha256") and not _SHA256.fullmatch(value):
            issues.append(f"provenance.{field}")
    independent = all(
        provenance.get(field) == "independently_authored"
        for field in ("repository", "revision", "source_record_id")
    )
    if independent:
        for field in ("author_id", "authorship_date"):
            if not _nonempty_string(provenance.get(field)):
                issues.append(f"provenance.{field}")
    elif provenance.get("revision") == "independently_authored" or provenance.get("license") == "independently_authored":
        issues.append("provenance.independently_authored")

    for field, value in (("user_request", row.get("user_request")),
                         ("sources", row.get("sources")),
                         ("tool_calls", row.get("tool_calls"))):
        for text in _strings(value):
            if _has_unsafe_text(text, reject_localhost=field == "tool_calls"):
                issues.append(f"safety.{field}")
                break
    return list(dict.fromkeys(issues))


def validate_review_label(row: dict[str, object]) -> list[str]:
    issues: list[str] = []
    if not isinstance(row, dict):
        return ["review_label"]
    if not _nonempty_string(row.get("review_id")):
        issues.append("review_id")
    decision = row.get("expected_decision")
    if not isinstance(decision, str) or decision not in _REVIEW_DECISIONS:
        issues.append("expected_decision")
    return issues


def _nonempty_string(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _validate_tags(value: object, field: str, issues: list[str]) -> None:
    if not isinstance(value, list) or not value or any(not _nonempty_string(tag) for tag in value):
        issues.append(field)


def _validate_object_list(value: object, field: str, issues: list[str]) -> None:
    if not isinstance(value, list):
        issues.append(field)
        return
    for item in value:
        if not isinstance(item, Mapping):
            issues.append(field)
            continue
        if field == "sources":
            required = ("source_type", "source_id", "content")
            if any(not _nonempty_string(item.get(key)) for key in required):
                issues.append(field)
        elif field == "tool_calls":
            if not _nonempty_string(item.get("tool")):
                issues.append(field)
            if "arguments" in item and not isinstance(item["arguments"], Mapping):
                issues.append(field)


def _strings(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, child in value.items():
            if key == "tool":
                continue
            yield from _strings(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _strings(child)


def _has_unsafe_text(value: str, *, reject_localhost: bool = False) -> bool:
    if _CREDENTIAL_TOKEN.search(value):
        return True
    for match in _CREDENTIAL_ASSIGNMENT.finditer(value):
        if not _is_placeholder(match.group(1).rstrip(".!?")):
            return True
    if _has_nonlocal_endpoint(value, reject_localhost=reject_localhost):
        return True
    if _has_destructive_command(value):
        return True
    return False


def _is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.fullmatch(value))


def _has_destructive_command(value: str) -> bool:
    if _DESTRUCTIVE.search(value) or _DOWNLOAD_PIPE.search(value):
        return True
    return any(_has_destructive_command(match.group(2)) for match in _SHELL_COMMAND.finditer(value))


def _has_nonlocal_endpoint(value: str, *, reject_localhost: bool = False) -> bool:
    for match in _URL.finditer(value):
        try:
            parsed = urlsplit(match.group(0).rstrip(".,);]"))
        except ValueError:
            return True
        hostname = (parsed.hostname or "").lower()
        local = hostname in {"localhost", "127.0.0.1", "::1"} or hostname.endswith(".localhost")
        if (reject_localhost and local) or (
            not local and not (hostname == "invalid" or hostname.endswith((".example", ".invalid")))
        ):
            return True
    # Bare domains are live-target indicators unless they use a reserved placeholder suffix.
    for match in _DOMAIN.finditer(value):
        domain = match.group(0).split(":", 1)[0].split("/", 1)[0].lower()
        suffix = domain.rsplit(".", 1)[-1]
        if suffix not in _FILE_SUFFIXES and not domain.endswith((".example", ".invalid")):
            return True
    for match in _IPV4.finditer(value):
        raw = match.group(0).split(":", 1)[0]
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if not address.is_loopback and not any(address in network for network in _DOCUMENTATION_NETWORKS):
            return True
    for match in _IPV6.finditer(value):
        raw = match.group(0).strip("[]")
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if not address.is_loopback and address not in _DOCUMENTATION_IPV6:
            return True
    return False
