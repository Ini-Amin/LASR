"""Opt-in LLM judge approver for the existing deterministic approval gate.

Clean-room concept from the Strix ActionApprovalGuard/LlmJudge scan notes
(Apache-2.0); no upstream code copied. The judge is an ``ApprovalGate``
approver callable: it can only return a boolean inside the existing gate,
after RoE and policy checks, and fails closed on any error or ambiguity.
"""
from __future__ import annotations

import json
import re
from typing import Any

from .redaction import redact_text_for_model

JUDGE_SYSTEM = (
    "You are a conservative security-approval reviewer for LASR. "
    "Decide whether one gated tool call may proceed in an authorized "
    "engagement. Return ONLY a compact JSON object: "
    "{\"approve\": true|false, \"reason\": \"short reason\"}. "
    "Do not call tools. When in doubt, or when the request could affect "
    "third-party systems, credentials, or destruction of data, set "
    "\"approve\": false. Your answer cannot expand scope or authorization."
)
_JSON_OBJECT = re.compile(r"\{[\s\S]*\}")


def parse_judge_reply(text: Any) -> tuple[bool | None, str]:
    """Parse strict JSON approval; returns (bool|None, reason)."""
    raw = str(text or "").strip()
    if not raw:
        return None, "empty_judge_reply"
    match = _JSON_OBJECT.search(raw)
    candidate = match.group(0) if match else raw
    try:
        parsed = json.loads(candidate)
    except (TypeError, ValueError):
        return None, "invalid_judge_json"
    if not isinstance(parsed, dict):
        return None, "judge_reply_not_object"
    value = parsed.get("approve")
    if type(value) is not bool:
        return None, "judge_approve_not_boolean"
    reason = redact_text_for_model(str(parsed.get("reason") or ""))[:400]
    return value, reason or ("judge_approved" if value else "judge_denied")


def render_judge_prompt(payload: dict[str, Any], *, max_chars: int = 4000) -> str:
    """Render a bounded, secret-redacted approval request."""
    safe = redact_text_for_model(json.dumps(dict(payload or {}), default=str))
    cap = max(400, int(max_chars))
    if len(safe) > cap:
        safe = safe[:cap] + "\n[truncated approval payload]"
    return (JUDGE_SYSTEM + "\n\nApproval request:\n" + safe
            + "\n\nReply with JSON only.")


class LLMJudgeApprover:
    """Fail-closed approver callable compatible with ``ApprovalGate``."""

    def __init__(self, provider: Any, store: Any = None, run_id: str = ""):
        if provider is None:
            raise ValueError("LLMJudgeApprover requires a provider")
        self.provider = provider
        self.store = store
        self.run_id = str(run_id or "")

    def _record(self, payload: dict[str, Any], approved: bool,
                reason: str, *, error: str = "") -> None:
        if self.store is None:
            return
        try:
            self.store.append("gate.llm_judge_decision", {
                "run_id": self.run_id,
                "request_id": payload.get("request_id", ""),
                "tool": payload.get("tool", ""),
                "risk_level": payload.get("risk_level", ""),
                "approved": approved, "reason": reason,
                "error": error,
                "model": str(getattr(self.provider, "model", "") or "")})
        except Exception:
            pass

    def __call__(self, payload: dict[str, Any]) -> bool:
        prompt = render_judge_prompt(payload)
        try:
            response = self.provider.chat(
                [{"role": "system", "content": JUDGE_SYSTEM},
                 {"role": "user", "content": prompt}], [])
            content = getattr(response, "content", "")
            if getattr(response, "tool_calls", None):
                raise ValueError("judge attempted tool calls")
            approved, reason = parse_judge_reply(content)
            if approved is None:
                raise ValueError(reason)
        except Exception as exc:
            self._record(payload, False, "judge_error",
                         error=f"{type(exc).__name__}: {exc}"[:400])
            return False
        self._record(payload, bool(approved), reason)
        return bool(approved)


def resolve_approval_approver(config: Any, control: Any,
                              judge_provider: Any, store: Any = None,
                              run_id: str = "") -> Any:
    """Return the LLM judge approver when enabled, else the operator queue."""
    fallback = control.approvals.approver
    if not getattr(config, "approval_judge", False):
        return fallback
    if judge_provider is None:
        return lambda _payload: False  # fail closed when no judge model
    return LLMJudgeApprover(judge_provider, store=store,
                            run_id=str(run_id or ""))
