from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable, Mapping, Sequence


_ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_UNSAFE_VALUE = re.compile(r"\$\{|\$\(|`")


def is_valid_env_name(value: str) -> bool:
    return bool(_ENV_KEY.fullmatch(value))


def load_env_file(path: str | Path) -> dict[str, str]:
    env_path = Path(path)
    if env_path.stat().st_mode & 0o077:
        raise ValueError(f"Credential file {env_path} has unsafe permissions; run chmod 600 {env_path}.")

    return parse_env_text(env_path.read_text(encoding="utf-8"))


def parse_env_text(document: str) -> dict[str, str]:
    """Parse literal KEY=value content without evaluating shell syntax."""
    values: dict[str, str] = {}
    for line_number, raw_line in enumerate(document.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        key, separator, raw_value = line.partition("=")
        key = key.strip()
        if not separator or not is_valid_env_name(key):
            raise ValueError(f"Credential file has an invalid key on line {line_number}.")
        if key in values:
            raise ValueError(f"Credential file has a duplicate key on line {line_number}: {key}")

        value = raw_value.strip()
        if _UNSAFE_VALUE.search(value):
            raise ValueError(f"Credential file has unsafe interpolation syntax on line {line_number}.")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        values[key] = value
    return values


def select_target_env(values: Mapping[str, str], required_names: Sequence[str]) -> dict[str, str]:
    return {name: values[name] for name in required_names if values.get(name)}


def redact_secrets(value: str, secrets: Iterable[str]) -> str:
    redacted = value
    for secret in sorted(set(filter(None, secrets)), key=len, reverse=True):
        redacted = redacted.replace(secret, "[redacted]")
    return redacted
