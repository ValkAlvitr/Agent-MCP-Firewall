from __future__ import annotations

import json
from pathlib import Path

from traceguard.models import PolicyConfig


DEFAULT_POLICY = PolicyConfig(
    sensitive_paths=(
        "~/.ssh/*",
        "~/.aws/*",
        "/etc/cron*",
        "/etc/systemd/*",
        "/Library/LaunchAgents/*",
        "~/.config/autostart/*",
        "~/.config/systemd/user/*",
        "~/Library/LaunchAgents/*",
        "C:/Users/*/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/*",
        ".env",
        ".env.sample",
        "*/.env",
        "*/.env.sample",
        "*id_rsa*",
    ),
    secret_keys=("secret", "token", "password", "api_key", "apikey", "private_key", "access_key"),
    dangerous_exec_patterns=(
        r"(curl|wget)\b.*\|\s*(sh|bash)",
        r"base64\b.*(-d|--decode).*\|\s*(sh|bash|python|perl)",
        r"\b(curl|wget)\b[^;&|]*(?:-o|--output)\s+\S+[^;&|]*[;&|]+\s*(?:sh|bash|zsh|python[0-9.]*)\b",
        r"\beval\b.{0,120}\b(base64|openssl)\b.{0,40}(-d|--decode|decrypt)",
        r"\brm\s+-rf\s+(/|~|\$HOME)",
        r"bash\s+-c\s+['\"].*(curl|wget|nc|ncat)",
    ),
    dsl_rules=(),
)


def load_policy_config(path: str | Path | None = None) -> PolicyConfig:
    if path is None:
        return DEFAULT_POLICY
    raw = Path(path).read_text(encoding="utf-8")
    data = json.loads(raw)
    return PolicyConfig(
        sensitive_paths=tuple(data.get("sensitive_paths", DEFAULT_POLICY.sensitive_paths)),
        secret_keys=tuple(data.get("secret_keys", DEFAULT_POLICY.secret_keys)),
        dangerous_exec_patterns=tuple(data.get("dangerous_exec_patterns", DEFAULT_POLICY.dangerous_exec_patterns)),
        dsl_rules=tuple(data.get("dsl_rules", DEFAULT_POLICY.dsl_rules)),
    )
