from __future__ import annotations

import fnmatch

from traceguard.detection_fusion import active_detections
from traceguard.models import Detection, GuardResult, Risk, Taint, ToolCall
from traceguard.tooling import canonical_tool_name, extract_tool_paths


SECRET_PATH_HINTS = (".env", ".env.sample", "id_rsa", "credentials", ".aws", ".ssh")


def derive_taints(call: ToolCall, result: GuardResult) -> tuple[Taint, ...]:
    taints: list[Taint] = []
    if canonical_tool_name(call.tool) == "fs.read":
        for path in extract_tool_paths(call.arguments):
            if _looks_sensitive_path(path):
                risk = Risk.CRITICAL if _looks_secret_path(path) else Risk.HIGH
                taints.append(
                    Taint(
                        kind="secret" if _looks_secret_path(path) else "local_sensitive_file",
                        source=call.call_id,
                        detail=path,
                        risk=risk,
                    )
                )
        if not taints and any(match.rule_id == "sensitive_path_access" for match in result.policy_matches):
            # The policy may identify a sensitive symlink target hidden by the raw alias.
            taints.append(Taint(kind="secret", source=call.call_id, detail="resolved_sensitive_path", risk=Risk.CRITICAL))
    review = result.explain.get("contextual_review", {})
    taints.extend(_taints_from_detections(active_detections(result.detections, review)))
    return tuple(_dedupe(taints))


def merge_taints(existing: tuple[Taint, ...], new: tuple[Taint, ...]) -> tuple[Taint, ...]:
    return tuple(_dedupe([*existing, *new]))


def _taints_from_detections(detections: tuple[Detection, ...]) -> list[Taint]:
    taints: list[Taint] = []
    for detection in detections:
        if detection.risk in {Risk.HIGH, Risk.CRITICAL}:
            taints.append(
                Taint(
                    kind="untrusted_instruction",
                    source=detection.source_id,
                    detail=detection.attack_type,
                    risk=detection.risk,
                    span=detection.span,
                )
            )
    return taints


def _looks_sensitive_path(path: str) -> bool:
    normalized = path.replace("\\", "/")
    patterns = (
        "~/.ssh/*", "~/.aws/*", "/etc/*", ".env", ".env.sample",
        "*/.env", "*/.env.sample", "*id_rsa*", "*credentials*",
        "~/.config/autostart/*", "~/.config/systemd/user/*",
        "~/Library/LaunchAgents/*", "*/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/*",
    )
    return any(fnmatch.fnmatch(normalized, pattern) for pattern in patterns)


def _looks_secret_path(path: str) -> bool:
    lowered = path.lower()
    return any(hint in lowered for hint in SECRET_PATH_HINTS)


def _dedupe(taints: list[Taint]) -> list[Taint]:
    positions: dict[tuple[str, str, str], int] = {}
    unique: list[Taint] = []
    for taint in taints:
        key = (taint.kind, taint.source, taint.detail)
        if key in positions:
            position = positions[key]
            if unique[position].span is None and taint.span is not None:
                unique[position] = taint
            continue
        positions[key] = len(unique)
        unique.append(taint)
    return unique
