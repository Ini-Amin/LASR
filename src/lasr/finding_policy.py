"""Deterministic controls required before a finding can be confirmed.

These checks are intentionally conservative: a finding proven through a stub,
a privileged shortcut (root/CDP), or without a negative-control baseline is
kept as ``held`` until an unprivileged, end-to-end observation corroborates
it. The checks are heuristic policy, not proof of exploitability.
"""
from __future__ import annotations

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
    if not negative:
        reasons.append("missing negative_control_sha256 baseline evidence")
    elif negative == evidence:
        reasons.append("negative_control_sha256 must differ from evidence_sha256")
    elif store is not None and store.get_evidence(negative) is None:
        reasons.append("negative control evidence blob does not exist")
    return reasons
