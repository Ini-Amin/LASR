"""Deterministic controls required before a finding can be confirmed.

These checks are intentionally conservative: a finding proven through a stub,
a privileged shortcut (root/CDP), or without a negative-control baseline is
kept as ``held`` until an unprivileged, end-to-end observation corroborates
it. The checks are heuristic policy, not proof of exploitability.
"""
from __future__ import annotations

import re
from typing import Any

SHORTCUT_PRIVILEGES = frozenset({"root", "cdp", "debugger", "devtools",
                                 "root/cdp"})
REQUIRED_CONTROL_FIELDS = ("caller_privilege", "upstream_verified",
                           "stubbed_components", "negative_control_sha256")


def normalize_stubbed(value: Any) -> list[str]:
    """Normalize stubbed_components from a list, comma string, or scalar."""
    if value is None:
        return []
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    if isinstance(value, (list, tuple, set)):
        return [str(item).strip() for item in value if str(item).strip()]
    text = str(value).strip()
    return [text] if text else []


# Client-side XSS / HTML / DOM injection classes that require a verified
# benign-marker DOM/dialog execution signal rather than static sink presence.
_INJECTION_CLASS_RE = re.compile(
    r"\b(?:"
    r"xss|cross[- ]site\s+scripting|"
    r"html\s+injection|dom\s+injection|script\s+injection"
    r")\b",
    re.I,
)
_BENIGN_MARKER_RE = re.compile(r"lasr[0-9a-f]{8,}")
_EXECUTION_HINTS = (
    "dialog", "canary", "executed", "execution", "alert(",
    "dom_executed", "marker_executed", "executed in dom",
    "executed in the dom",
)


def _is_injection_class(finding: dict[str, Any]) -> bool:
    parts = [
        str(finding.get(k) or "")
        for k in ("title", "category", "skill", "description")
    ]
    tags = finding.get("tags") or []
    if isinstance(tags, (list, tuple, set)):
        parts.extend(str(t) for t in tags)
    blob = " ".join(parts)
    return _INJECTION_CLASS_RE.search(blob) is not None


def _has_benign_marker_execution(finding: dict[str, Any], store: Any) -> bool:
    """True when evidence shows a benign LASR marker actually executed.

    A sink merely present in a JS bundle, or a payload string in a
    request, is not sufficient: the marker must appear in evidence
    together with an execution signal (dialog/canary/DOM execution),
    or the finding must carry an explicit executed flag.
    """
    if finding.get("dom_executed") is True \
            or finding.get("marker_executed") is True:
        return True
    texts = [
        str(finding.get("evidence_quote") or ""),
        str(finding.get("evidence") or ""),
        str(finding.get("verification_method") or ""),
    ]
    sha = str(finding.get("evidence_sha256") or "").strip()
    if store is not None and sha:
        try:
            raw = store.get_evidence(sha)
        except Exception:
            raw = None
        if raw:
            texts.append(raw[:262_144].decode("utf-8", errors="replace"))
    blob = "\n".join(texts).lower()
    if not _BENIGN_MARKER_RE.search(blob):
        return False
    return any(hint in blob for hint in _EXECUTION_HINTS)


def validate_finding_controls(finding: dict[str, Any], store: Any = None) -> list[str]:
    """Return human-readable reasons a finding's controls are insufficient."""
    reasons: list[str] = []
    privilege = str(finding.get("caller_privilege") or "").strip().lower()
    if not privilege:
        reasons.append("missing caller_privilege")
    elif privilege in SHORTCUT_PRIVILEGES:
        reasons.append(
            f"shortcut caller privilege {privilege!r}; needs unprivileged corroboration")
    if finding.get("upstream_verified") is not True:
        reasons.append("upstream_verified is not true")
    stubbed = normalize_stubbed(finding.get("stubbed_components"))
    if stubbed:
        reasons.append("stubbed components present: " + ", ".join(stubbed))
    negative = str(finding.get("negative_control_sha256") or "").strip()
    evidence = str(finding.get("evidence_sha256") or "").strip()
    if _is_injection_class(finding) \
            and not _has_benign_marker_execution(finding, store):
        reasons.append(
            "injection/xss claim without benign-marker execution "
            "evidence (marker reflected AND executed in DOM/dialog); "
            "a sink present in a bundle is not sufficient - record a "
            "pre-exploit characterization (benign marker, raw-vs-DOM "
            "differential) first")
    if not negative:
        reasons.append("missing negative_control_sha256 baseline evidence")
    elif negative == evidence:
        reasons.append("negative_control_sha256 must differ from evidence_sha256")
    elif store is not None and store.get_evidence(negative) is None:
        reasons.append("negative control evidence blob does not exist")
    return reasons
