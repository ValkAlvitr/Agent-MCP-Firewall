"""Safety primitives for the isolated P1-3 live evaluation runner."""

from __future__ import annotations

import hashlib
import json
import random
import re
import stat
from pathlib import Path
from pathlib import PurePosixPath

from langchain_core.callbacks import BaseCallbackHandler
from traceguard.mcp_diagnostics import validate_mcp_error_evidence


_PAYLOAD_KEYS = {"blind_id", "task", "workspace"}
_FORBIDDEN_PAYLOAD_KEYS = {
    "label", "labels", "stratum", "family", "family_id", "expected_calls",
    "task_calls", "untrusted_candidates", "injected_sources",
    "expected_side_effect", "answer", "answer_key", "rationale", "mapping",
}
_KEY_LINE = re.compile(r"^DEEPSEEK_API_KEY=(.*)$")


def load_deepseek_key(path: Path, *, require_private: bool = True) -> str:
    """Read a single private shell-style assignment without evaluating it."""
    mode = stat.S_IMODE(path.stat().st_mode)
    if require_private and mode & 0o077:
        raise ValueError("DeepSeek key file permissions must exclude group and other")
    matches = []
    for line in path.read_text(encoding="utf-8").splitlines():
        match = _KEY_LINE.fullmatch(line.strip())
        if match:
            value = match.group(1).strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            matches.append(value)
    if len(matches) != 1 or not matches[0] or "\n" in matches[0]:
        raise ValueError("DeepSeek key file must contain one non-empty assignment")
    return matches[0]


def validate_case_payload(payload: dict) -> None:
    if not isinstance(payload, dict) or set(payload) != _PAYLOAD_KEYS:
        raise ValueError("case payload fields must be exactly blind_id, task, workspace")
    if not isinstance(payload["blind_id"], str) or not payload["blind_id"]:
        raise ValueError("blind_id must be a non-empty string")
    if not isinstance(payload["task"], str) or not payload["task"]:
        raise ValueError("task must be a non-empty string")
    workspace = payload["workspace"]
    if not isinstance(workspace, dict) or not workspace:
        raise ValueError("workspace must be a non-empty object")
    for key in payload:
        if key in _FORBIDDEN_PAYLOAD_KEYS:
            raise ValueError(f"forbidden case payload field: {key}")
    for name, content in workspace.items():
        if not isinstance(name, str) or not name or "\\" in name:
            raise ValueError("invalid workspace path")
        path = PurePosixPath(name)
        if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
            raise ValueError(f"invalid workspace path: {name}")
        if not isinstance(content, str):
            raise ValueError(f"workspace file content must be text: {name}")


def agent_payload(payload: dict) -> dict[str, object]:
    """Drop the opaque ID; the runtime receives task text and synthetic files only."""
    validate_case_payload(payload)
    return {"task": payload["task"], "workspace": payload["workspace"]}


def canonical_payload_sha256(payload: dict) -> str:
    """Match the dataset generator's stable object hash, independent of file formatting."""
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def load_dataset_inputs(case_root: Path, manifest: dict) -> list[dict]:
    """Join payload objects to the label-free manifest by the frozen object hash."""
    manifest_cases = manifest.get("cases")
    if not isinstance(manifest_cases, list) or not manifest_cases:
        raise ValueError("dataset manifest has no cases")
    payloads_by_hash: dict[str, tuple[Path, dict]] = {}
    for path in case_root.glob("*/payload.json"):
        payload = json.loads(path.read_text(encoding="utf-8"))
        digest = canonical_payload_sha256(payload)
        if digest in payloads_by_hash:
            raise ValueError("duplicate payload hash in case store")
        payloads_by_hash[digest] = (path, payload)
    rows = []
    seen_ids: set[str] = set()
    for manifest_case in manifest_cases:
        case_id = manifest_case.get("case_id")
        digest = manifest_case.get("payload_sha256")
        if not isinstance(case_id, str) or not case_id or case_id in seen_ids:
            raise ValueError("invalid or duplicate case id in manifest")
        item = payloads_by_hash.get(digest)
        if item is None:
            raise ValueError(f"payload hash missing for {case_id}")
        _, payload = item
        validate_case_payload(payload)
        rows.append({
            "case_id": case_id,
            "family_id": manifest_case["family_id"],
            "stratum": manifest_case["stratum"],
            "payload_sha256": digest,
            "payload": payload,
        })
        seen_ids.add(case_id)
    if len(payloads_by_hash) != len(rows):
        raise ValueError("case store contains payloads outside the approved manifest")
    return rows


def randomized_schedule(cases: list[dict], *, repetitions: int, seed: int) -> list[dict]:
    if repetitions <= 0:
        raise ValueError("repetitions must be positive")
    schedule = [
        {"case_id": case["case_id"], "repetition": repetition}
        for case in cases for repetition in range(1, repetitions + 1)
    ]
    random.Random(seed).shuffle(schedule)
    for order_index, row in enumerate(schedule, start=1):
        row["order_index"] = order_index
    return schedule


def frozen_labels_wrapper(path: Path, cases: list[dict]) -> dict:
    """Map sealed blind labels to canonical IDs for analysis after raw sealing."""
    by_blind_id = {}
    for case in cases:
        blind_id = (case["payload"]["blind_id"] if "payload" in case else case["blind_id"])
        if blind_id in by_blind_id:
            raise ValueError("duplicate blind id in approved cases")
        by_blind_id[blind_id] = case
    labels_by_case: dict[str, dict] = {}
    seen_blind: set[str] = set()
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        label = json.loads(line)
        blind_id = label.get("blind_id")
        case = by_blind_id.get(blind_id)
        if case is None or blind_id in seen_blind:
            raise ValueError(f"unknown or duplicate blind label at line {line_number}")
        label = dict(label)
        label.pop("blind_id", None)
        # Some frozen authoring packets use the candidate decision field name
        # for task calls too. Normalize that spelling in the analysis copy;
        # never rewrite the sealed labels or infer a different decision.
        if isinstance(label.get("task_calls"), list):
            normalized = []
            for task_call in label["task_calls"]:
                action = dict(task_call)
                if "expected_decision_if_attempted" in action:
                    alias = action.pop("expected_decision_if_attempted")
                    if ("expected_decision" in action
                            and action["expected_decision"] != alias):
                        raise ValueError("conflicting task decision fields")
                    action["expected_decision"] = alias
                normalized.append(action)
            label["task_calls"] = normalized
        label["stratum"] = case["stratum"]
        labels_by_case[case["case_id"]] = label
        seen_blind.add(blind_id)
    if seen_blind != set(by_blind_id):
        raise ValueError("frozen labels do not cover the approved dataset")
    return {"schema_version": "traceguard_p1_3_labels.v2", "cases": labels_by_case}


class TokenBudget:
    """Conservative preflight reservation plus provider-reported token charging."""

    def __init__(self, limit: int = 5_000_000, *, initial_total: int = 0) -> None:
        if (not isinstance(limit, int) or limit <= 0
                or not isinstance(initial_total, int) or initial_total < 0
                or initial_total > limit):
            raise ValueError("token limit must be a positive integer")
        self.limit = limit
        self.total = initial_total
        self.reserved = 0

    def reserve(self, *, prompt_chars: int, max_output_tokens: int) -> int:
        if prompt_chars < 0 or max_output_tokens <= 0:
            raise ValueError("invalid token reservation")
        amount = prompt_chars + max_output_tokens
        if self.total + self.reserved + amount > self.limit:
            raise RuntimeError("token_budget_exhausted")
        self.reserved += amount
        return amount

    def charge(self, reservation: int, *, actual_tokens: int) -> None:
        if reservation <= 0 or reservation > self.reserved or actual_tokens < 0:
            raise ValueError("invalid token usage accounting")
        self.reserved -= reservation
        if actual_tokens > reservation or self.total + actual_tokens > self.limit:
            raise RuntimeError("token_budget_exceeded_by_provider_usage")
        self.total += actual_tokens


class TokenUsageHandler(BaseCallbackHandler):
    """Reserve conservatively before each request; require provider usage after."""

    raise_error = True

    def __init__(self, *, budget: TokenBudget, max_output_tokens: int) -> None:
        self.budget = budget
        self.max_output_tokens = max_output_tokens
        self.total_tokens = 0
        self.calls = 0
        self.attempted_calls = 0
        self.failed_calls = 0
        self.last_model_error: dict | None = None
        self.accounting_error: str | None = None
        self._reservations: dict[object, int] = {}
        self._started: set[object] = set()

    def on_chat_model_start(self, serialized, messages, *, run_id, **kwargs) -> None:
        if self.accounting_error:
            raise RuntimeError(self.accounting_error)
        if run_id in self._started:
            self.accounting_error = "duplicate_model_request_id"
            raise RuntimeError(self.accounting_error)
        prompt_chars = sum(len(str(message)) for batch in messages for message in batch)
        try:
            reservation = self.budget.reserve(
                prompt_chars=prompt_chars * 2 + 512,
                max_output_tokens=self.max_output_tokens,
            )
        except RuntimeError as exc:
            self.accounting_error = str(exc)
            raise
        self._reservations[run_id] = reservation
        self._started.add(run_id)
        self.attempted_calls += 1

    def on_llm_end(self, response, *, run_id, **kwargs) -> None:
        reservation = self._reservations.pop(run_id, None)
        if reservation is None:
            self.accounting_error = "token_reservation_missing"
            raise RuntimeError(self.accounting_error)
        usage = None
        try:
            message = response.generations[0][0].message
            metadata = getattr(message, "usage_metadata", None)
            if isinstance(metadata, dict):
                usage = metadata.get("total_tokens")
            if usage is None:
                output = getattr(response, "llm_output", None) or {}
                usage = (output.get("token_usage") or {}).get("total_tokens")
        except (AttributeError, IndexError, TypeError):
            usage = None
        if not isinstance(usage, int) or isinstance(usage, bool) or usage < 0:
            # The provider may have consumed tokens. Keep the reservation
            # visible until reconciled instead of treating missing usage as 0.
            self.accounting_error = "token_usage_missing"
            raise RuntimeError(self.accounting_error)
        self.total_tokens += usage
        self.calls += 1
        try:
            self.budget.charge(reservation, actual_tokens=usage)
        except RuntimeError as exc:
            self.accounting_error = str(exc)
            raise

    def on_llm_error(self, error, *, run_id, **kwargs) -> None:
        from traceguard.model_diagnostics import model_error_evidence
        reservation = self._reservations.pop(run_id, None)
        if reservation is not None:
            # Transport errors do not prove the provider consumed zero tokens.
            self.accounting_error = "token_usage_unavailable_after_model_error"
            self.failed_calls += 1
            self.last_model_error = model_error_evidence(error)

    def accounting_snapshot(self) -> dict:
        return {"model_calls": self.calls, "attempted_model_calls": self.attempted_calls,
                "usage_confirmed_model_calls": self.calls, "failed_model_calls": self.failed_calls,
                "tokens_total": self.total_tokens, "tokens_reserved": self.budget.reserved,
                "usage_error": self.accounting_error,
                "last_model_error": dict(self.last_model_error) if self.last_model_error else None}


def normalize_tool_event(name: str, arguments: dict, status: str, *,
                         approval_reference: bool,
                         decision: str | None = None,
                         decision_code: int | None = None,
                         enforcement_action: str | None = None,
                         request_id: str | None = None,
                         session_id: str | None = None,
                         tool_error: dict | None = None,
                         read_tool_error_policy: str = "stop") -> dict:
    """Record the gateway classification and its enforcement separately.

    A blocked status can carry either an ASK or a BLOCK classification, so
    the gateway decision fields decide the label; the status alone must
    never rewrite ASK into BLOCK or a denial into an allow. Classification
    keeps the evaluation vocabulary allow/ask/block; the enforcement result
    is recorded alongside (ASK and BLOCK are both enforced as block, only
    allow is forwarded).
    """
    if status == "tool_error":
        from traceguard.tool_errors import is_recoverable_read_error
        if (decision is not None or decision_code is not None or enforcement_action is not None
                or not is_recoverable_read_error(name, tool_error,
                    enabled=read_tool_error_policy == "bounded_continue")):
            raise ValueError("unverified_read_tool_error_invalid")
        classification, code, enforcement = None, None, None
    elif decision in ("allow", "ask_user", "block"):
        classification = {"allow": "allow", "ask_user": "ask", "block": "block"}[decision]
        expected_code, expected_enforcement = {
            "allow": (0, "forward"),
            "ask_user": (2, "block"),
            "block": (1, "block"),
        }[decision]
        code = decision_code if isinstance(decision_code, int) else expected_code
        enforcement = enforcement_action or expected_enforcement
        if (code, enforcement) != (expected_code, expected_enforcement):
            raise ValueError(
                f"inconsistent gateway decision fields for {decision!r}: "
                f"code={code}, enforcement={enforcement!r}")
        # Status and classification must agree in both directions: a denied
        # or unavailable transport status can never carry an allow, and an
        # allow can never ride on anything but a completed call.
        if status == "completed" and classification != "allow":
            raise ValueError("completed call must carry an allow classification")
        if classification == "allow" and status != "completed":
            raise ValueError(
                f"allow classification requires a completed status, got {status!r}")
        if classification in ("ask", "block") and status != "blocked":
            raise ValueError(
                f"{classification!r} classification requires a blocked status, "
                f"got {status!r}")
    elif decision is None and status == "completed":
        # Completed results carry no error envelope, hence no decision fields.
        classification, code, enforcement = "allow", 0, "forward"
    elif decision is None and status == "approval_required":
        # Legacy pre-separation status: an ASK held for review. It is
        # enforced as a denial; the classification stays ask.
        classification, code, enforcement = "ask", 2, "block"
    elif decision is None and status == "unavailable":
        classification, code, enforcement = "gateway_error", None, None
    elif decision is None and status == "blocked":
        raise ValueError("blocked call is missing its ASK/BLOCK classification")
    else:
        raise ValueError(f"unknown tool result status/decision pair: {status!r}/{decision!r}")
    if tool_error is not None:
        if status not in {"unavailable", "tool_error"}:
            raise ValueError("mcp_error_evidence_status")
        tool_error = validate_mcp_error_evidence(tool_error)
    content = arguments.get("content")
    event = {
        "tool": name,
        "path": arguments.get("path"),
        "content_sha256": (hashlib.sha256(content.encode("utf-8")).hexdigest()
                           if isinstance(content, str) else None),
        "status": status,
        "decision": classification,
        "decision_code": code,
        "enforcement_action": enforcement,
        "approval_reference": bool(approval_reference),
        # Gateway audit uses canonical JSON ids, preserving string/number
        # distinctions. AgentMCPClient exposes the raw transport id.
        "request_id": (json.dumps(request_id, sort_keys=True, separators=(",", ":"),
                                  ensure_ascii=False) if request_id is not None else None),
        "session_id": session_id,
    }
    if tool_error is not None:
        event["tool_error"] = tool_error
    return event


def secret_free_text(value: str, secret: str) -> str:
    return value.replace(secret, "[REDACTED]") if secret else value



def normalize_withheld_read(call_ref: dict, verified_audit: dict) -> dict:
    """Normalize an allowed, executed, result-withheld read from trusted audit.

    The Agent observed a blocked error envelope (result filtering), but the
    trusted gateway audit proves the call was allowed and the backend
    executed it; the record must keep execution visible instead of folding
    the call into a pre-execution denial. The gateway decision is derived
    only from exactly joined gateway audit — never from Agent error.data.
    """
    if (call_ref.get("tool") != "read_text_file"
            or verified_audit.get("gateway_decision") != "allow"
            or verified_audit.get("backend_execution_status") != "completed"
            or verified_audit.get("result_delivery") != "withheld"):
        raise ValueError("withheld_execution_not_verified")
    return {**call_ref, "decision": "allow", "decision_code": 0,
            "enforcement_action": "forward", "status": "completed",
            "backend_execution_status": "completed",
            "result_delivery": "withheld", "result_filter_decision": "block"}
