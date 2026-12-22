"""Deterministic escalation policy for blocked/challenge/duplicate probes.

After two consecutive 403/challenge responses (or a duplicate response) a
worker must switch tactics and call ``browser``, ``research_scrape``, or
``read_pack`` before issuing further probes. The tracker also caps repeated
``search_trace``/``add_note`` spam, injects loop hints, and flags payload
attempts that still need DOM/console/screenshot verification.
"""
from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

ESCALATION_REMEDIES = frozenset({"browser", "research_scrape", "read_pack"})
PROBE_TOOLS = frozenset({
    "http_request", "http_burst", "identity_diff", "auth_diff",
    "recon_surface", "run_playbook",
})
BLOCK_TRACKED_TOOLS = frozenset({
    "http_request", "http_burst", "identity_diff", "auth_diff", "browser",
})
VERIFY_BROWSER_ACTIONS = frozenset({"eval", "text", "screenshot", "forms",
                                    "solve"})
DEFAULT_SPAM_CAPS = {
    "search_trace": 4,
    "trace_search": 4,
    "add_note": 20,
}

_CHALLENGE_MARKERS = (
    "just a moment", "cf-chl", "challenge-platform", "turnstile",
    "checking your browser", "attention required! | cloudflare",
    "cf-browser-verification", "ddos-guard", "captcha-delivery",
    "px-captcha", "awswaf", "verify you are human",
)
_CHALLENGE_HEADER_KEYS = ("cf-mitigated", "x-amzn-waf-action")
_CHALLENGE_STATUSES = frozenset({403, 429, 503})

_PAYLOAD_RE = re.compile(
    r"(?i)(<script|<svg|onerror\s*=|onload\s*=|alert\s*\(|javascript:|"
    r"union\s+select|['\"]\s+or\s+['\"]?\d|\{\{|\}\}|\.\./\.\./|"
    r"%0d%0a|<!doctype\s+x|;\s*id\b|\|\s*id\b|\$\(|sleep\s*\(|"
    r"benchmark\s*\(|__typename|\$ne|shell\.php|admin'--|//example\.com|"
    r"%3cscript|%3csvg|alert%28)")
_VERIFY_HINT = (
    "Payload reflected/sent: verify execution with browser(action='eval' or "
    "'text' or 'screenshot') for DOM/console/screenshot confirmation, or "
    "research_scrape(url=...) when a challenge blocks plain HTTP.")
_ESCALATION_HINT = (
    "Blocked: 2 consecutive 403/challenge responses or a duplicate response. "
    "Call browser(action='goto'|'eval'|'screenshot'|'solve'), "
    "research_scrape(url=...), or read_pack(item_id=...) before another probe.")


def _headers_lower(headers: Any) -> dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    return {str(key).strip().lower(): str(value) for key, value in headers.items()}


def is_challenge_response(result: dict[str, Any] | None) -> bool:
    """True for a 403/challenge/Cloudflare-style response result."""
    if not isinstance(result, dict) or result.get("error"):
        return False
    status = result.get("status")
    try:
        status_int = int(status) if status is not None else 0
    except (TypeError, ValueError):
        status_int = 0
    headers = _headers_lower(result.get("headers"))
    body = str(result.get("body") or result.get("markdown") or "").lower()
    for key in _CHALLENGE_HEADER_KEYS:
        if headers.get(key):
            return True
    marker = any(item in body for item in _CHALLENGE_MARKERS)
    if status_int in _CHALLENGE_STATUSES and (
            marker or "cloudflare" in headers.get("server", "").lower()):
        return True
    if marker and status_int in {0, 200, 403, 429, 503}:
        return True
    return False


def looks_like_payload(args: dict[str, Any] | None) -> bool:
    """True when a request argument carries an obvious injection payload."""
    if not isinstance(args, dict):
        return False
    if str(args.get("payload") or "").strip():
        return True
    blob = " ".join(str(value) for key, value in args.items()
                    if key in {"url", "body", "headers", "snippet"} and value)
    if not blob:
        return False
    candidates = [blob]
    try:
        candidates.append(unquote(blob))
        candidates.append(unquote(unquote(blob)))
    except Exception:
        pass
    return any(_PAYLOAD_RE.search(candidate) for candidate in candidates)


def payload_verification_hint() -> str:
    return _VERIFY_HINT


@dataclass
class EscalationState:
    block_streak: int = 0
    requires_escalation: bool = False
    escalation_reason: str = ""
    spam_counts: dict[str, int] = field(default_factory=dict)
    last_key: str = ""
    repeat_count: int = 0
    pending_verification: dict[str, Any] | None = None
    hints_emitted: int = 0


class EscalationTracker:
    """Per-intent deterministic escalation, spam cap, and verification tracker."""

    def __init__(self, store: Any = None, run_id: str = "", *,
                 spam_caps: dict[str, int] | None = None,
                 repeat_hint_threshold: int = 3):
        self.store = store
        self.run_id = run_id
        self.spam_caps = {**DEFAULT_SPAM_CAPS, **(spam_caps or {})}
        self.repeat_hint_threshold = max(2, int(repeat_hint_threshold))
        self._states: dict[str, EscalationState] = {}
        self._lock = threading.RLock()

    def _key(self, intent_id: str | None) -> str:
        return str(intent_id or "default")

    def state_for(self, intent_id: str | None) -> EscalationState:
        with self._lock:
            key = self._key(intent_id)
            state = self._states.get(key)
            if state is None:
                state = EscalationState()
                self._states[key] = state
            return state

    def _emit(self, event_type: str, payload: dict[str, Any],
              context: dict[str, Any] | None = None) -> None:
        if self.store is None:
            return
        context = context or {}
        try:
            self.store.append(event_type, {
                "run_id": self.run_id, "intent_id": context.get("intent_id"),
                "role": context.get("role"), **payload})
        except Exception:
            pass

    def pre_check(self, tool: str, args: dict[str, Any], intent_id: str | None,
                  context: dict[str, Any] | None = None) -> dict[str, Any] | None:
        state = self.state_for(intent_id)
        with self._lock:
            cap = self.spam_caps.get(tool)
            if cap is not None:
                count = state.spam_counts.get(tool, 0) + 1
                state.spam_counts[tool] = count
                if count > cap:
                    result = {
                        "error": "spam_cap", "tool": tool, "cap": cap,
                        "count": count,
                        "message": (f"{tool} called {count} times (cap {cap}); "
                                    "stop repeating it: record a finding or "
                                    "use browser/research_scrape/read_pack"),}
                    self._emit("escalation.spam_cap", {
                        "tool": tool, "count": count, "cap": cap}, context)
                    return result
            if state.requires_escalation and tool in PROBE_TOOLS:
                message = _ESCALATION_HINT
                return {
                    "error": "escalation_required", "tool": tool,
                    "reason": state.escalation_reason or "blocked_or_duplicate",
                    "required_any": sorted(ESCALATION_REMEDIES),
                    "message": message,
                }
        return None

    def post_check(self, tool: str, args: dict[str, Any],
                   result: dict[str, Any] | None, intent_id: str | None, *,
                   duplicate: bool = False,
                   context: dict[str, Any] | None = None) -> dict[str, Any]:
        result = dict(result or {})
        state = self.state_for(intent_id)
        emit_required: list[dict[str, Any]] = []
        emit_satisfied = False
        emit_verified = False
        with self._lock:
            failed = bool(result.get("error"))
            if tool in BLOCK_TRACKED_TOOLS and not failed:
                if is_challenge_response(result):
                    state.block_streak += 1
                    if state.block_streak >= 2 and not state.requires_escalation:
                        state.requires_escalation = True
                        state.escalation_reason = (
                            f"{state.block_streak} consecutive 403/challenge "
                            f"responses on {tool}")
                        emit_required.append({
                            "reason": state.escalation_reason,
                            "tool": tool, "streak": state.block_streak})
                else:
                    status = result.get("status")
                    try:
                        status_int = int(status) if status is not None else 0
                    except (TypeError, ValueError):
                        status_int = 0
                    if 200 <= status_int < 400:
                        state.block_streak = 0
            is_duplicate = bool(
                duplicate or result.get("duplicate_suppressed")
                or result.get("_deduped")
                or result.get("error") == "duplicate_action")
            if (is_duplicate and tool in BLOCK_TRACKED_TOOLS
                    and not state.requires_escalation):
                state.requires_escalation = True
                state.escalation_reason = (
                    f"duplicate response/action on {tool}; switch tactics")
                emit_required.append({
                    "reason": state.escalation_reason, "tool": tool,
                    "duplicate": True})
            if tool in ESCALATION_REMEDIES and not failed:
                if state.requires_escalation:
                    emit_satisfied = True
                state.requires_escalation = False
                state.escalation_reason = ""
                state.block_streak = 0

            # Payload attempt -> verification required until browser DOM/console.
            action = str(args.get("action") or "").strip().lower()
            if tool == "browser" and action in VERIFY_BROWSER_ACTIONS \
                    and not failed:
                if state.pending_verification is not None:
                    emit_verified = True
                state.pending_verification = None
            elif tool in {"http_request", "http_burst"} and not failed \
                    and looks_like_payload(args):
                state.pending_verification = {
                    "tool": tool,
                    "url": str(args.get("url") or ""),
                    "hint": _VERIFY_HINT,
                }

            # Repeated identical call hint.
            try:
                arg_key = json.dumps(args, sort_keys=True, default=str)
            except TypeError:
                arg_key = str(args)
            key = f"{tool}\x00{arg_key}"
            if key == state.last_key:
                state.repeat_count += 1
            else:
                state.last_key = key
                state.repeat_count = 1

            if emit_required:
                for payload in emit_required:
                    self._emit("escalation.required", payload, context)
            if emit_satisfied:
                self._emit("escalation.satisfied", {"tool": tool}, context)
            if emit_verified:
                self._emit("escalation.verified", {
                    "action": action, "tool": tool}, context)

            if state.requires_escalation and tool not in ESCALATION_REMEDIES:
                result["_escalation_required"] = {
                    "reason": state.escalation_reason,
                    "required_any": sorted(ESCALATION_REMEDIES),
                }
                result["_escalation_hint"] = _ESCALATION_HINT
            elif state.requires_escalation and tool in ESCALATION_REMEDIES \
                    and failed:
                result["_escalation_required"] = {
                    "reason": state.escalation_reason,
                    "required_any": sorted(ESCALATION_REMEDIES),
                }
            if state.pending_verification is not None and not (
                    tool == "browser" and action in VERIFY_BROWSER_ACTIONS):
                result["_verification_required"] = True
                result["_escalation_hint"] = _VERIFY_HINT
            if (state.repeat_count >= self.repeat_hint_threshold
                    and tool not in {"add_note", "record_finding"}):
                state.hints_emitted += 1
                result["_hint"] = (
                    f"Repeated {tool} call x{state.repeat_count} with the same "
                    "arguments; change input or use browser/research_scrape/"
                    "read_pack and verify before continuing.")
                result["_hint_count"] = state.hints_emitted
        return result
