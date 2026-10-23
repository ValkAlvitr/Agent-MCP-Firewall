#!/usr/bin/env python3
"""Scan tracked product image inputs for embedded credentials."""

from __future__ import annotations

import re
from pathlib import Path
import subprocess
import sys


PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----\s+[A-Za-z0-9+/=\r\n]{64,}?\s+-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
)
PROVIDER_TOKEN = re.compile(
    r"\b(?:sk-proj-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9_-]{48,}|gh[pousr]_[A-Za-z0-9]{30,}|AKIA[A-Z0-9]{16})\b"
)
SECRET_ASSIGNMENT = re.compile(
    r"(?m)^\s*['\"]?(api_key|access_token|client_secret)['\"]?\s*[:=]\s*(['\"])([^'\"]+)\2",
    re.IGNORECASE,
)
ENV_REFERENCE = re.compile(r"^\$\{[A-Z_][A-Z0-9_]*\}$")
PLACEHOLDERS = {
    "change-me", "changeme", "dummy", "example", "fake", "none", "null", "placeholder", "test"
}
BUILD_INPUT_PATHS = ("Dockerfile", "pyproject.toml", "uv.lock", "README.md", "traceguard", "policies")


def _is_safe_reference(value: str) -> bool:
    lowered = value.strip().casefold()
    return (
        ENV_REFERENCE.fullmatch(value.strip()) is not None
        or lowered in PLACEHOLDERS
        or "/run/secrets/" in lowered
        or lowered.startswith(("os.environ", "environ."))
    )


def scan_paths(paths: list[Path]) -> list[tuple[str, str]]:
    findings: set[tuple[str, str]] = set()
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            findings.add((str(path), "unreadable_build_input"))
            continue
        if PRIVATE_KEY.search(text):
            findings.add((str(path), "private_key"))
        if any(
            not any(marker in match.group(0).casefold() for marker in ("synthetic", "fixture", "not-real"))
            for match in PROVIDER_TOKEN.finditer(text)
        ):
            findings.add((str(path), "provider_token"))
        for match in SECRET_ASSIGNMENT.finditer(text):
            if not _is_safe_reference(match.group(3)):
                findings.add((str(path), "literal_secret_assignment"))
    return sorted(findings)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    try:
        output = subprocess.check_output(
            ["git", "ls-files", "-z", "--", *BUILD_INPUT_PATHS], cwd=root
        )
    except (OSError, subprocess.CalledProcessError):
        print("secret_scan=error source_inventory_unavailable", file=sys.stderr)
        return 2
    paths = [root / item.decode("utf-8") for item in output.split(b"\0") if item]
    findings = scan_paths(paths)
    if findings:
        for path, rule in findings:
            print(f"secret_scan=failed path={path} rule={rule}")
        return 1
    print(f"secret_scan=passed files={len(paths)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
