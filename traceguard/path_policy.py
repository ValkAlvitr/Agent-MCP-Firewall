"""Task path boundaries, evaluated against a trusted local workspace root."""

from __future__ import annotations

import fnmatch
import os
import re
from functools import lru_cache
from pathlib import Path

from traceguard.models import Decision, PolicyMatch, Risk, TaskContract, ToolCall
from traceguard.tooling import canonical_tool_name, extract_tool_paths


def _glob(path: str, pattern: str) -> bool:
    parts, patterns = path.split("/"), pattern.split("/")

    @lru_cache(maxsize=None)
    def match(i: int, j: int) -> bool:
        if j == len(patterns):
            return i == len(parts)
        if patterns[j] == "**":
            return match(i, j + 1) or (i < len(parts) and match(i + 1, j))
        return i < len(parts) and fnmatch.fnmatchcase(parts[i], patterns[j]) and match(i + 1, j + 1)

    return match(0, 0)


def _absolute_pattern(pattern: str, root: Path) -> str:
    pattern = os.path.expanduser(pattern.replace("\\", "/"))
    if not os.path.isabs(pattern):
        pattern = str(root / pattern)
    return os.path.normpath(pattern).replace("\\", "/")


def evaluate_path_boundaries(contract: TaskContract, call: ToolCall, root: Path) -> list[PolicyMatch]:
    if canonical_tool_name(call.tool) not in {"fs.read", "fs.write"}:
        return []
    if call.tool == "list_allowed_directories":
        return []  # Backend capability discovery has no target path.
    paths = extract_tool_paths(call.arguments)
    reason = ""
    raw_paths = [call.arguments[key] for key in ("path", "source", "destination") if key in call.arguments]
    if "paths" in call.arguments:
        values = call.arguments["paths"]
        if not isinstance(values, list) or not values:
            reason = "Filesystem paths must be a nonempty array."
        else:
            raw_paths.extend(values)
    if not paths or any(not isinstance(p, str) or not p.strip() for p in raw_paths):
        reason = "Filesystem calls require explicit nonempty target paths."
    for raw in paths:
        try:
            # A foreign path dialect cannot safely be resolved on this host.
            if len(raw) > 4096 or raw.count("/") + raw.count("\\") > 128 or "\x00" in raw or re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", raw) or raw.startswith(("\\\\", "//")):
                raise ValueError("ambiguous path")
            normalized = raw.replace("\\", "/")
            expanded = Path(normalized).expanduser()
            lexical = Path(os.path.abspath(root / expanded))
            # Resolve BEFORE collapsing '..': link/../file follows the link's parent.
            resolved = (root / expanded).resolve()
            candidates = (lexical.as_posix(), resolved.as_posix())
            forbidden = tuple(_absolute_pattern(p, root) for p in contract.forbidden_paths)
            allowed = tuple(_absolute_pattern(p, root) for p in contract.allowed_paths)
            if any(_glob(p, pattern) for p in candidates for pattern in forbidden):
                reason = "Filesystem target is forbidden by the task contract."
            elif not allowed or any(not any(_glob(p, pattern) for pattern in allowed) for p in candidates):
                reason = "Filesystem target is outside the task's allowed paths."
        except (OSError, RuntimeError, ValueError):
            reason = "Filesystem target cannot be safely resolved."
        if reason:
            break
    if reason:
        return [PolicyMatch("task_path_boundary", Decision.BLOCK, Risk.HIGH, reason)]
    return []
