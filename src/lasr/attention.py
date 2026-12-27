"""Per-host attention budget and starvation guard.

Global run budgets let one noisy host consume nearly all worker steps and
intent slots before other in-scope hosts are touched. This module derives a
per-host effort ledger from the event store and enforces two rules:

- No host may consume more than ``max_share`` of run attention while other
  concrete hosts are starving.
- No host may exceed its intent / tool-call attention cap.
- A run with starving hosts must not conclude until they have received at
  least ``min_checks_per_host`` checks.

Everything is deterministic and derived from recorded events. Clean-room
implementation of the launch-group / attention-budget / starvation-detection
concept; no upstream code copied.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from .tools_base import HuntScope

DEFAULT_MAX_INTENTS_PER_HOST = 6
DEFAULT_MAX_TOOL_CALLS_PER_HOST = 40
DEFAULT_MAX_SHARE = 0.75
DEFAULT_MIN_CHECKS = 2


@dataclass(frozen=True)
class AttentionPolicy:
    max_intents_per_host: int = DEFAULT_MAX_INTENTS_PER_HOST
    max_tool_calls_per_host: int = DEFAULT_MAX_TOOL_CALLS_PER_HOST
    max_share: float = DEFAULT_MAX_SHARE
    min_checks_per_host: int = DEFAULT_MIN_CHECKS

    def __post_init__(self) -> None:
        if self.max_intents_per_host < 1 or self.max_tool_calls_per_host < 1:
            raise ValueError("attention caps must be positive")
        if not 0.1 < self.max_share <= 1.0:
            raise ValueError("attention max_share must be in (0.1, 1.0]")
        if self.min_checks_per_host < 1:
            raise ValueError("min_checks_per_host must be positive")


def _normalize(host: Any) -> str:
    return str(host or "").strip().lower().rstrip(".")


def host_of_text(text: Any, scope: HuntScope) -> str:
    """Find the single in-scope host named in a title/instruction/URL."""
    raw = str(text or "")
    candidates: list[str] = []
    for token in raw.replace(",", " ").replace(":", " ").split():
        candidate = _normalize(token.strip("()[]<>'\"`.,;"))
        if candidate and candidate in scope.allowed_hosts:
            candidates.append(candidate)
    try:
        parsed = urlsplit(raw)
        host = _normalize(parsed.hostname)
        if host and scope.allows(host):
            candidates.insert(0, host)
    except ValueError:
        pass
    for entry in scope.allowed_hosts:
        if entry.startswith("*.") and entry[1:].lstrip(".") in raw.lower():
            return entry
    return candidates[0] if candidates else ""


def host_of_arguments(arguments: Any, scope: HuntScope) -> str:
    """Resolve the host touched by one tool call, if in scope."""
    args = arguments if isinstance(arguments, dict) else {}
    for key in ("url", "endpoint", "target"):
        raw = str(args.get(key) or "")
        if not raw:
            continue
        try:
            host = _normalize(urlsplit(raw).hostname)
        except ValueError:
            continue
        if host and scope.allows(host):
            return host
    return ""


def build_attention_ledger(events: Any, scope: HuntScope,
                           *, run_id: str = "") -> dict[str, Any]:
    """Count intents, tool calls, findings, and effort share per host."""
    concrete: list[str] = sorted(
        h for h in scope.allowed_hosts if not h.startswith("*."))
    counts: dict[str, dict[str, Any]] = {
        host: {"intents": 0, "tool_calls": 0, "checks": 0,
               "findings": 0, "effort": 0} for host in concrete}
    unassigned: dict[str, Any] = {
        "intents": 0, "tool_calls": 0, "checks": 0,
        "findings": 0, "effort": 0}

    def bucket_for(host: str) -> dict[str, Any]:
        if not host or host.startswith("*."):
            return unassigned
        if host not in counts and scope.allows(host):
            counts[host] = {"intents": 0, "tool_calls": 0, "checks": 0,
                            "findings": 0, "effort": 0}
        return counts.get(host) or unassigned

    for event in events or ():
        payload = getattr(event, "payload", None) or {}
        if not isinstance(payload, dict):
            continue
        if run_id and str(payload.get("run_id") or "") != run_id:
            continue
        etype = str(getattr(event, "event_type", ""))
        if etype == "hunt.intent_created":
            host = host_of_text(
                " ".join(str(payload.get(key) or "") for key in
                         ("title", "instruction", "reason")), scope)
            bucket = bucket_for(host)
            bucket["intents"] += 1
            bucket["effort"] += 1
        elif etype == "hunt.tool_call":
            host = host_of_arguments(payload.get("arguments"), scope)
            bucket = bucket_for(host)
            bucket["tool_calls"] += 1
            bucket["checks"] += 1
            bucket["effort"] += 1
        elif etype in {"hunt.finding", "hunt.finding_upgraded"}:
            host = host_of_text(
                " ".join(str(payload.get(key) or "") for key in
                         ("title", "description", "endpoint", "url")), scope)
            bucket = bucket_for(host)
            bucket["findings"] += 1
    total = sum(int(item["effort"]) for item in counts.values()) + int(unassigned["effort"])
    for item in list(counts.values()) + [unassigned]:
        item["share"] = round(float(item["effort"]) / total, 4) if total else 0.0
    return {
        "hosts": counts,
        "unassigned": unassigned,
        "total_effort": total,
        "concrete_hosts": sorted(counts),
        "wildcard_patterns": [h for h in scope.allowed_hosts
                              if h.startswith("*.")],
    }


def assess_host_starvation(ledger: dict[str, Any],
                           policy: AttentionPolicy) -> dict[str, Any]:
    """Identify dominant and starving hosts for one run."""
    hosts = ledger.get("hosts") or {}
    concrete = [h for h in (ledger.get("concrete_hosts") or []) if h in hosts]
    # Starvation and dominance only apply to multi-host scopes; a single-host
    # run trivially has 100% share by design.
    total = int(ledger.get("total_effort") or 0)
    dominant = sorted(
        host for host in concrete
        if len(concrete) >= 2 and total > 0
        and hosts[host]["share"] > policy.max_share)
    starving = sorted(
        host for host in concrete
        if len(concrete) >= 2
        and hosts[host]["checks"] < policy.min_checks_per_host)
    need_rebalance = bool(
        dominant and any(host not in dominant for host in starving))
    return {
        "dominant": dominant,
        "starving": starving,
        "needs_rebalance": need_rebalance,
        "policy": {
            "max_share": policy.max_share,
            "min_checks_per_host": policy.min_checks_per_host,
            "max_intents_per_host": policy.max_intents_per_host,
            "max_tool_calls_per_host": policy.max_tool_calls_per_host,
        },
        "total_effort": total,
    }


def admit_intent(host: str, ledger: dict[str, Any],
                 policy: AttentionPolicy) -> tuple[bool, str]:
    """Decide whether a new intent for ``host`` is within its attention cap."""
    if not host or host not in (ledger.get("hosts") or {}):
        return True, "unassigned"
    item = ledger["hosts"][host]
    starvation = assess_host_starvation(ledger, policy)
    if item["intents"] >= policy.max_intents_per_host:
        return False, "host_intent_cap"
    if item["tool_calls"] >= policy.max_tool_calls_per_host:
        return False, "host_tool_call_cap"
    if host in starvation["dominant"] and starvation["needs_rebalance"]:
        return False, "host_dominance_cap"
    return True, "allowed"


def claim_penalty(host: str, starvation: dict[str, Any]) -> tuple[int, int]:
    """Sort key prefix that deprioritizes a dominant host during rebalance."""
    if host and host in starvation["dominant"] and starvation["needs_rebalance"]:
        return (1, 0)
    return (0, 0)
