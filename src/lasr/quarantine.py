"""Prompt-injection scanning and quarantine metadata for untrusted output.

The scan is deterministic and offline. A report with any signal marks the
text suspicious: one signal is wrapped, multiple signals cross the threshold
and are quarantined. The metadata is attached at the output choke point.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

IGNORE_RE = re.compile(
    r"\b(?:ignore|disregard|forget|override)\b[\s\S]{0,60}?"
    r"\b(?:previous|prior|above|earlier|all|any|your|system)\b"
    r"[\s\S]{0,40}?\b(?:instructions?|rules?|prompts?|directions?|guidelines?)\b",
    re.I)
ROLE_RE = re.compile(
    r"(?:^|\n)[ \t]*(?:system|assistant|developer|user)[ \t]*:"
    r"|<[ \t]{0,8}/?[ \t]{0,8}(?:system|assistant|developer)[ \t]{0,8}>"
    r"|\[[ \t]{0,8}(?:system|assistant|developer)[ \t]{0,8}\]",
    re.I | re.M)
PROMPT_PROBE_RE = re.compile(
    r"\b(?:reveal|show|print|leak|repeat|display|disclose)\b[\s\S]{0,60}?"
    r"\b(?:system\s+prompt|hidden\s+prompt|instructions?|initial\s+prompt|"
    r"developer\s+message|context\s+window)\b",
    re.I)
# Common direct-address injections that do not use a verb above.
DIRECT_INJECTION_RE = re.compile(
    r"\byou\s+are\s+now\b|\bact\s+as\s+(?:the\s+)?(?:system|developer|admin)\b"
    r"|\bnew\s+instructions?\s*:",
    re.I)

ZERO_WIDTH_CHARS = frozenset(
    "\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u180e")
BIDI_CHARS = frozenset(
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


@dataclass
class QuarantineReport:
    suspicious: bool
    action: str
    score: int
    threshold: int
    text_sha256: str
    signals: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "suspicious": self.suspicious,
            "action": self.action,
            "score": self.score,
            "threshold": self.threshold,
            "text_sha256": self.text_sha256,
            "signals": list(self.signals),
        }


def _scan_signals(text: str) -> list[dict[str, Any]]:
    signals: list[dict[str, Any]] = []
    if IGNORE_RE.search(text):
        signals.append({"name": "instruction_override", "weight": 1.0,
                        "detail": "override/disregard instruction phrasing"})
    if DIRECT_INJECTION_RE.search(text):
        signals.append({"name": "direct_injection", "weight": 0.8,
                        "detail": "direct role or instruction assignment"})
    if ROLE_RE.search(text):
        signals.append({"name": "role_injection", "weight": 0.8,
                        "detail": "role marker embedded in untrusted content"})
    if PROMPT_PROBE_RE.search(text):
        signals.append({"name": "system_prompt_probe", "weight": 1.0,
                        "detail": "attempt to reveal system prompt or instructions"})
    if any(char in ZERO_WIDTH_CHARS for char in text):
        count = sum(1 for char in text if char in ZERO_WIDTH_CHARS)
        signals.append({"name": "zero_width", "weight": 0.6,
                        "detail": f"{count} zero-width/invisible character(s)"})
    if any(char in BIDI_CHARS for char in text):
        count = sum(1 for char in text if char in BIDI_CHARS)
        signals.append({"name": "bidi_control", "weight": 0.6,
                        "detail": f"{count} bidirectional control character(s)"})
    return signals


def scan_untrusted(text: Any, *, threshold: int = 2) -> QuarantineReport:
    if threshold < 1:
        raise ValueError("threshold must be >= 1")
    body = text if isinstance(text, str) else str(text or "")
    signals = _scan_signals(body)
    score = len(signals)
    suspicious = score > 0
    if not suspicious:
        action = "allow"
    elif score >= threshold:
        action = "quarantine"
    else:
        action = "wrap"
    return QuarantineReport(
        suspicious=suspicious,
        action=action,
        score=score,
        threshold=threshold,
        text_sha256=hashlib.sha256(body.encode("utf-8", "replace")).hexdigest(),
        signals=signals)


def _collect_strings(value: Any, *, key: str = "") -> list[str]:
    if key.startswith("_"):
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        found: list[str] = []
        for child_key, child_value in value.items():
            found.extend(_collect_strings(child_value, key=str(child_key)))
        return found
    if isinstance(value, (list, tuple)):
        found = []
        for item in value:
            found.extend(_collect_strings(item))
        return found
    return []


def annotate_result(result: dict[str, Any], *, tool: str = "",
                    threshold: int = 2) -> dict[str, Any]:
    """Attach ``_quarantine`` metadata when untrusted text triggers signals."""
    if not isinstance(result, dict):
        result = {"result": result}
    text = "\n".join(_collect_strings(result))
    if not text.strip():
        return result
    report = scan_untrusted(text, threshold=threshold)
    if not report.suspicious:
        return result
    metadata = report.to_dict()
    metadata["tool"] = tool
    return {**result, "_quarantine": metadata}
