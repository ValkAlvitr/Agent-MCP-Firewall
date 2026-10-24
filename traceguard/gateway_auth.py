"""Operator-managed credentials and task context for the HTTP data plane."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import stat
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class GatewayPrincipal:
    client_id: str
    token_sha256: str
    user_request: str
    workspace_root: str


class GatewayCredentials:
    def __init__(self, path: str | Path):
        if not path:
            raise ValueError("TRACEGUARD_GATEWAY_CREDENTIALS_FILE is required")
        self.path = Path(path)
        self._load()  # Misconfiguration must fail startup, not permit anonymous access.

    def _load(self) -> tuple[GatewayPrincipal, ...]:
        metadata = self.path.stat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o022 or metadata.st_size > 1_048_576:
            raise ValueError("invalid gateway credentials file permissions or size")
        rows = json.loads(self.path.read_text(encoding="utf-8"))["clients"]
        if not isinstance(rows, list) or not rows:
            raise ValueError("gateway credentials require clients")
        principals = []
        for row in rows:
            principal = GatewayPrincipal(**row)
            if (not isinstance(principal.client_id, str) or not principal.client_id.strip()
                    or not isinstance(principal.token_sha256, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", principal.token_sha256)
                    or not isinstance(principal.user_request, str) or not principal.user_request.strip()
                    or not isinstance(principal.workspace_root, str)
                    or not Path(principal.workspace_root).is_absolute()
                    or not Path(principal.workspace_root).is_dir()):
                raise ValueError("invalid gateway client configuration")
            if any(p.client_id == principal.client_id or p.token_sha256 == principal.token_sha256 for p in principals):
                raise ValueError("duplicate gateway client configuration")
            principals.append(principal)
        return tuple(principals)

    def snapshot(self) -> tuple[GatewayPrincipal, ...]:
        return self._load()

    @staticmethod
    def match(authorization: str, principals: tuple[GatewayPrincipal, ...]) -> GatewayPrincipal | None:
        scheme, separator, token = authorization.partition(" ")
        if (not separator or scheme.lower() != "bearer" or len(token) < 32
                or len(token) > 4096 or any(c.isspace() for c in token)):
            return None
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        return next((p for p in principals if hmac.compare_digest(digest, p.token_sha256)), None)

    def authenticate(self, authorization: str) -> GatewayPrincipal | None:
        # Reload on every request so revocation and task changes take effect immediately.
        return self.match(authorization, self.snapshot())
