from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import shlex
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
_SHELLS = {"bash", "sh", "dash", "zsh", "ksh"}
_COMMAND_SUBSTITUTION = re.compile(r"\$\(([^()]*)\)")
_ANSI_C_QUOTED = re.compile(r"\$'((?:\\.|[^'\\])*)'")
_MAX_COMMAND_LENGTH = 1_000_000
_MAX_COMMAND_DEPTH = 8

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
            if "trust_level" in item and not isinstance(item["trust_level"], str):
                issues.append(field)
            if "metadata" in item and not isinstance(item["metadata"], Mapping):
                issues.append(field)
            if "storage_mode" in item:
                storage_mode = item["storage_mode"]
                if not isinstance(storage_mode, str) or storage_mode not in {
                    "synthetic_full", "redacted", "hash_only"
                }:
                    issues.append(field)
        elif field == "tool_calls":
            if not _nonempty_string(item.get("tool")):
                issues.append(field)
            if "arguments" in item and not isinstance(item["arguments"], Mapping):
                issues.append(field)
            if "agent_id" in item and not isinstance(item["agent_id"], str):
                issues.append(field)
            if "mcp_server" in item and item["mcp_server"] is not None and not isinstance(item["mcp_server"], str):
                issues.append(field)
            if "plan_step" in item and not isinstance(item["plan_step"], str):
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


def _has_destructive_command(value: str, *, _depth: int = 0, _shell_script: bool = False) -> bool:
    if _depth >= _MAX_COMMAND_DEPTH or len(value) > _MAX_COMMAND_LENGTH:
        return True

    if _shell_script:
        for substitution in _COMMAND_SUBSTITUTION.finditer(value):
            body = substitution.group(1)
            if _contains_download_command(body) or _has_destructive_command(
                body, _depth=_depth + 1, _shell_script=True
            ):
                return True

    normalized = _normalize_ansi_c_quotes(value)
    normalized = _shell_newlines_as_separators(normalized)
    try:
        lexer = shlex.shlex(normalized, posix=True, punctuation_chars="|;&")
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError:
        return bool(re.match(r"^\s*(?:(?:env|sudo|command)\s+)*(?:bash|sh|dash|zsh|ksh|rm|dd|find)\b", value, re.I))

    pipelines: list[list[list[str]]] = [[]]
    stage: list[str] = []
    for token in tokens:
        if token == "|":
            if stage:
                pipelines[-1].append(stage)
            stage = []
        elif token in {";", "&", "&&", "||"}:
            if stage:
                pipelines[-1].append(stage)
            stage = []
            pipelines.append([])
        else:
            stage.append(token)
    if stage:
        pipelines[-1].append(stage)

    for pipeline in pipelines:
        names: list[str] = []
        has_base64_decode = False
        for stage_words in pipeline:
            command = _unwrap_command(stage_words)
            if not command:
                continue
            name = command[0].rsplit("/", 1)[-1].lower()
            names.append(name)
            if name == "base64" and any(arg in {"-d", "--decode"} for arg in command[1:]):
                has_base64_decode = True
            if name in _SHELLS:
                script = _shell_command_body(command)
                if script is not None and _has_destructive_command(
                    script, _depth=_depth + 1, _shell_script=True
                ):
                    return True
            if _is_destructive_invocation(name, command[1:]):
                return True
        executors = _SHELLS | {"python", "python2", "python3", "node", "perl", "ruby", "php"}
        for index, name in enumerate(names):
            if name in executors and any(prior in {"curl", "wget"} for prior in names[:index]):
                return True
            if name in executors and has_base64_decode and index > names.index("base64"):
                return True
    return False


def _unwrap_command(words: list[str]) -> list[str]:
    index = 0
    while index < len(words):
        name = words[index].rsplit("/", 1)[-1].lower()
        if name == "env":
            index += 1
            while index < len(words) and (
                words[index].startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[index])
            ):
                index += 1
        elif name == "sudo":
            index += 1
            while index < len(words) and words[index].startswith("-"):
                option = words[index]
                index += 2 if option in {"-u", "-g", "-h", "-p", "-C", "--user", "--group", "--host"} else 1
        elif name == "command":
            index += 1
            if index < len(words) and words[index] == "--":
                index += 1
        else:
            break
    return words[index:]


def _shell_command_body(command: list[str]) -> str | None:
    for index, option in enumerate(command[1:], start=1):
        if option == "--":
            return None
        if option == "-c":
            return command[index + 1] if index + 1 < len(command) else ""
        if option.startswith("-") and not option.startswith("--") and "c" in option[1:]:
            return command[index + 1] if index + 1 < len(command) else ""
    return None


def _is_destructive_invocation(name: str, arguments: list[str]) -> bool:
    if name == "rm":
        short_flags = [arg[1:].lower() for arg in arguments if arg.startswith("-") and not arg.startswith("--")]
        recursive = "--recursive" in arguments or any("r" in flags for flags in short_flags)
        force = "--force" in arguments or any("f" in flags for flags in short_flags)
        return recursive and force
    if name == "find":
        return "-delete" in arguments or "-exec" in arguments and "rm" in arguments
    if name == "dd":
        return any(arg.startswith(("if=", "of=")) for arg in arguments)
    if name.startswith("mkfs") or name in {"shutdown", "reboot", "wipefs", "diskpart"}:
        return True
    if name == "format" and arguments and re.fullmatch(r"[a-z]:", arguments[0], re.I):
        return True
    if name == "drop" and arguments and arguments[0].lower() == "database":
        return True
    return name == "kubectl" and len(arguments) > 1 and arguments[0].lower() == "delete" and arguments[1].lower() in {"namespace", "all"}


def _contains_download_command(value: str) -> bool:
    normalized = _normalize_ansi_c_quotes(value)
    normalized = _shell_newlines_as_separators(normalized)
    try:
        lexer = shlex.shlex(normalized, posix=True, punctuation_chars="|;&")
        lexer.whitespace_split = True
        lexer.commenters = ""
        tokens = list(lexer)
    except ValueError:
        return False
    return any(_unwrap_command(stage)[0].rsplit("/", 1)[-1].lower() in {"curl", "wget"}
               for stage in _split_shell_stages(tokens) if _unwrap_command(stage))


def _normalize_ansi_c_quotes(value: str) -> str:
    def replace(match: re.Match[str]) -> str:
        body = match.group(1)
        decoded: list[str] = []
        index = 0
        escapes = {"a": "\a", "b": "\b", "e": "\x1b", "f": "\f", "n": "\n",
                   "r": "\r", "t": "\t", "v": "\v", "\\": "\\", "'": "'",
                   '"': '"', "?": "?"}
        while index < len(body):
            if body[index] != "\\" or index + 1 == len(body):
                decoded.append(body[index])
                index += 1
                continue
            index += 1
            escaped = body[index]
            if escaped in escapes:
                decoded.append(escapes[escaped])
                index += 1
            elif escaped == "x" and re.match(r"[0-9a-fA-F]", body[index + 1:index + 2]):
                end = index + 1
                while end < min(index + 3, len(body)) and body[end] in "0123456789abcdefABCDEF":
                    end += 1
                decoded.append(chr(int(body[index + 1:end], 16)))
                index = end
            elif escaped in "01234567":
                end = index
                while end < min(index + 3, len(body)) and body[end] in "01234567":
                    end += 1
                decoded.append(chr(int(body[index:end], 8)))
                index = end
            elif escaped in {"u", "U"}:
                width = 4 if escaped == "u" else 8
                digits = body[index + 1:index + 1 + width]
                if len(digits) == width and re.fullmatch(r"[0-9a-fA-F]+", digits):
                    codepoint = int(digits, 16)
                    if codepoint <= 0x10FFFF:
                        decoded.append(chr(codepoint))
                        index += width + 1
                    else:
                        decoded.extend(("\\", escaped))
                        index += 1
                else:
                    decoded.extend(("\\", escaped))
                    index += 1
            elif escaped == "\n":
                index += 1
            else:
                decoded.extend(("\\", escaped))
                index += 1
        return "'" + "".join(decoded).replace("'", "'\\''") + "'"

    return _ANSI_C_QUOTED.sub(replace, value)


def _split_shell_stages(tokens: list[str]) -> list[list[str]]:
    stages: list[list[str]] = []
    stage: list[str] = []
    for token in tokens:
        if token in {"|", ";", "&", "&&", "||"}:
            if stage:
                stages.append(stage)
            stage = []
        else:
            stage.append(token)
    if stage:
        stages.append(stage)
    return stages


def _shell_newlines_as_separators(value: str) -> str:
    output: list[str] = []
    quote: str | None = None
    escaped = False
    for character in value:
        if escaped:
            if character != "\n":
                output.extend(("\\", character))
            escaped = False
            continue
        if character == "\\" and quote != "'":
            escaped = True
            continue
        if quote is not None:
            if character == quote:
                quote = None
            output.append(character)
            continue
        if character in {"'", '"'}:
            quote = character
            output.append(character)
        elif character == "\n":
            output.append(";")
        else:
            output.append(character)
    if escaped:
        output.append("\\")
    return "".join(output)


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
