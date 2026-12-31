"""Deterministic finding triage gate, CVSS v3.1 calculator, and chain correlator.

Stdlib-only module providing three purely analytical, deterministic helpers:
1. ``evaluate_finding_triage``: scores report quality, flags isolated
   informational noise, detects speculative phrasing on confirmed findings,
   enforces evidence/negative-control receipt presence, and verifies trust
   boundary crossings.
2. ``parse_and_score_cvss31`` and ``check_cvss_consistency``: exact FIRST.org
   CVSS v3.1 Base Score specification (Appendix A ``Roundup``, Scope-changed vs
   Scope-unchanged PR weights, strict canonical vector validation) plus
   finding consistency checks.
3. ``detect_chain_opportunities``: read-only analytical correlation across
   ``hunt.finding``, ``hunt.fact``, and ``hunt.tool_result`` ledger records to
   surface multi-primitive verification candidates (always ``status="candidate"``).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qsl, urlsplit

from .finding_policy import SHORTCUT_PRIVILEGES, normalize_stubbed
from .output import terminal_safe
from .redaction import finalize_report_draft
from .store import EventStore, select_run_id

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# ---------------------------------------------------------------------------
# 1. Finding Quality & Noise Gate
# ---------------------------------------------------------------------------

_CHAIN_EXEMPT_KEYS = ("chain_id", "chained_with", "correlated_findings")

_HEADER_NOISE_RE = re.compile(
    r"\b(?:"
    r"missing\s+(?:http\s+)?(?:response\s+)?security\s+headers?|"
    r"security\s+headers?\s+missing|"
    r"(?:missing|absent|lack(?:s|ing)?|no|without|does\s+not\s+(?:set|send|return|include))\s+"
    r"(?:(?:a|an|the)\s+)?(?:(?:http\s+)?(?:response\s+)?(?:security\s+)?header[:\s-]+)?"
    r"(?:strict-transport-security|hsts|content-security-policy|csp|"
    r"x-frame-options|xfo|x-content-type-options|referrer-policy|"
    r"permissions-policy|feature-policy|x-xss-protection|"
    r"cross-origin-opener-policy|coop|cross-origin-embedder-policy|coep|"
    r"cross-origin-resource-policy|corp)(?:\s+header)?|"
    r"(?:hsts|strict-transport-security|content-security-policy|csp|x-frame-options|"
    r"x-content-type-options|referrer-policy|permissions-policy)\s+"
    r"(?:(?:http\s+)?(?:response\s+)?header\s+)?(?:is\s+)?(?:not\s+(?:set|present|configured|returned)|missing|absent)"
    r")\b",
    re.I,
)

_HEADER_IMPACT_EXEMPT_RE = re.compile(
    r"\b(?:"
    r"state[- ]changing\s+clickjacking|"
    r"clickjacking\s+(?:verified|confirmed|on\s+(?:password|transfer|delete|admin|account))|"
    r"(?:xss|script\s+execution)\s+(?:verified|confirmed|executed)|"
    r"csp\s+bypass\s+(?:verified|confirmed|executed)"
    r")\b",
    re.I,
)

_DNS_NOISE_RE = re.compile(
    r"\b(?:"
    r"(?:missing|absent|weak|invalid|no|without|does\s+not\s+(?:have|publish))\s+"
    r"(?:(?:a|an|the)\s+)?(?:dns\s+)?(?:spf|dmarc|dkim|caa|dnssec|bimi)\b|"
    r"(?:spf|dmarc|dkim|caa|dnssec)\s+(?:dns\s+)?record\s+"
    r"(?:is\s+)?(?:missing|absent|not\s+(?:found|configured|set|published))|"
    r"dmarc\s+policy\s+(?:set\s+to\s+none|not\s+enforced)"
    r")\b",
    re.I,
)

_DNS_IMPACT_EXEMPT_RE = re.compile(
    r"\b(?:subdomain\s+takeover|dangling\s+dns|spoofed\s+email\s+delivered)\b",
    re.I,
)

_BANNER_NOISE_RE = re.compile(
    r"\b(?:"
    r"(?:server|software|framework|technology|php|nginx|apache|iis|express)\s+"
    r"(?:version\s+)?(?:banner|header|disclosure|fingerprint(?:ing)?)|"
    r"version\s+(?:banner|disclosure)\b|"
    r"x-powered-by\s+(?:header\s+)?(?:disclosure|exposed|present|reveals?)|"
    r"server\s+header\s+(?:discloses?|exposes?|reveals?)"
    r")\b",
    re.I,
)

_BANNER_IMPACT_EXEMPT_RE = re.compile(
    r"\b(?:cve-\d{4}-\d{4,7}|remote\s+code\s+execution|\brce\b|"
    r"command\s+execution|arbitrary\s+file\s+read|sql\s+injection)\b",
    re.I,
)

_COOKIE_NOISE_RE = re.compile(
    r"\b(?:"
    r"cookies?\s+(?:is\s+|are\s+)?(?:missing|without|lacks?|lacking)\s+(?:the\s+)?"
    r"(?:httponly|secure|samesite)\b|"
    r"(?:missing|absent|no)\s+(?:the\s+)?(?:httponly|secure|samesite)\s+"
    r"(?:cookie\s+)?(?:flag|attribute)|"
    r"(?:httponly|secure|samesite)\s+(?:flag|attribute)\s+"
    r"(?:is\s+)?(?:missing|not\s+set|absent)|"
    r"cookie\s+attribute\s+(?:misconfiguration|missing|weak)"
    r")\b",
    re.I,
)

_COOKIE_IMPACT_EXEMPT_RE = re.compile(
    r"\b(?:"
    r"stolen\s+(?:session\s+)?cookie|"
    r"cookie\s+(?:exfiltrat(?:ed|ion)|stolen|read\s+via\s+document\.cookie)|"
    r"session\s+hijack(?:ed|ing)\s+(?:verified|confirmed|demonstrated)|"
    r"executed\s+(?:xss|csrf)"
    r")\b",
    re.I,
)

_SELF_ONLY_NOISE_RE = re.compile(
    r"\b(?:"
    r"self[- ]xss|self[- ]csrf|self[- ]only|self[- ]inflicted|"
    r"paste[- ]?jacking|devtools\s+console|user\s+must\s+paste|"
    r"ui[- ]only\s+(?:issue|bug|quirk)|cosmetic\s+(?:ui\s+)?issue|"
    r"logout\s+csrf|"
    r"(?:only\s+affects|affects\s+only)\s+(?:the\s+)?(?:user'?s\s+)?own\b|"
    r"own\s+browser\s+only|local\s+ui\s+only"
    r")\b",
    re.I,
)

_SELF_ONLY_EXEMPT_RE = re.compile(
    r"\b(?:"
    r"login\s+csrf\s+(?:chain|forcing\s+victim)|"
    r"chained\s+with\s+(?:csrf|clickjacking)|"
    r"stored\s+xss\s+(?:affecting|in)\s+(?:another|other)\s+user"
    r")\b",
    re.I,
)

# Per WHATWG Fetch/CORS, browsers reject Access-Control-Allow-Origin: *
# whenever credentials: 'include' is requested, even if ACAC: true is sent.
_CORS_WILDCARD_NOISE_RE = re.compile(
    r"(?:"
    r"(?:access-control-allow-origin|acao)\s*[:=]\s*\*|"
    r"cors\s+wildcard\s*\(\*\)|"
    r"wildcard\s+cors"
    r")",
    re.I,
)

_CORS_IMPACT_EXEMPT_RE = re.compile(
    r"\b(?:"
    r"origin\s+reflection\s+(?:with|and)\s+(?:credentials|authenticated)|"
    r"reflect(?:s|ed|ing)\s+(?:arbitrary|untrusted)\s+origin|"
    r"authenticated\s+(?:pii|session|token|account)\s+(?:exfiltrat|read|stolen)"
    r")\b",
    re.I,
)

_SPECULATIVE_RE = re.compile(
    r"\b(?:"
    r"could\s+potentially|"
    r"might\s+(?:be\s+able\s+to\s+)?allow|"
    r"theoretical(?:ly)?|"
    r"may\s+potentially|"
    r"could\s+possibly|"
    r"possibly\s+allow|"
    r"appears\s+to\s+be\s+vulnerable|"
    r"assumed\s+to\s+be\s+vulnerable|"
    r"if\s+an\s+attacker\s+(?:were|was)\s+able"
    r")\b",
    re.I,
)

_SELF_OWNED_BOUNDARY_RE = re.compile(
    r"\b(?:"
    r"(?:their|user'?s|caller'?s|own)\s+(?:own\s+)?"
    r"(?:profile|account|session|data|settings|preferences|bio|record|resource)|"
    r"self[- ]owned|same[- ]user|same\s+account|"
    r"no\s+trust[- ]boundary|without\s+(?:a\s+)?trust[- ]boundary"
    r")\b",
    re.I,
)

_CROSS_BOUNDARY_INDICATOR_RE = re.compile(
    r"\b(?:"
    r"(?:other|another|different|second|victim)\s+(?:user|account|tenant|org|organization|customer)|"
    r"cross[- ]tenant|cross[- ]user|cross[- ]account|cross[- ]origin|"
    r"privilege\s+escalation|unauthenticated\s+(?:access|read|write|admin)|"
    r"\bidor\b|\bbola\b|\bbfla\b|\bcsrf\b|\bssrf\b|\bsqli\b|"
    r"sql\s+injection|command\s+injection|\brce\b|path\s+traversal|"
    r"stored\s+xss|reflected\s+xss|dom\s+xss|account\s+takeover|"
    r"auth(?:entication)?\s+bypass|session\s+hijack"
    r")\b",
    re.I,
)

_GATE_PENALTIES: dict[str, int] = {
    "noise_self_only": 55,
    "noise_cors_wildcard": 50,
    "noise_informational_header": 45,
    "noise_dns_record": 45,
    "noise_version_banner": 45,
    "noise_cookie_attribute": 45,
    "missing_trust_boundary": 30,
    "speculative_language": 25,
    "missing_evidence_sha256": 25,
    "missing_negative_control_sha256": 15,
    "shortcut_privilege": 20,
    "stubbed_components": 20,
}

_GATE_REMEDIATION: dict[str, str] = {
    "noise_cors_wildcard": (
        "Browsers reject Access-Control-Allow-Origin: * for credentialed "
        "requests even when Access-Control-Allow-Credentials: true is set. "
        "Prove arbitrary Origin reflection with authenticated data theft, "
        "or downgrade to informational."
    ),
    "noise_informational_header": (
        "Demonstrate concrete cross-boundary impact (e.g., state-changing "
        "clickjacking or verified CSP bypass) or downgrade to informational."
    ),
    "noise_dns_record": (
        "Correlate with a proven mail-spoofing or subdomain-takeover vector "
        "or classify as informational DNS hygiene."
    ),
    "noise_version_banner": (
        "Prove an exploitable vulnerability/CVE against the exposed component "
        "rather than reporting version presence alone."
    ),
    "noise_cookie_attribute": (
        "Chain the missing cookie attribute with an active XSS, CSRF, or "
        "session-hijacking proof, or downgrade to informational."
    ),
    "noise_self_only": (
        "Chain with a victim-delivery mechanism (e.g., CSRF or stored injection) "
        "or reject as non-actionable self-only UI behavior."
    ),
    "speculative_language": (
        "Replace speculative wording ('could potentially', 'might allow', "
        "'theoretical') with observed behavior and verbatim receipts, or hold."
    ),
    "missing_evidence_sha256": (
        "Attach a valid 64-character SHA-256 evidence_sha256 digest from an "
        "external observation blob."
    ),
    "missing_negative_control_sha256": (
        "Attach a distinct negative_control_sha256 baseline digest proving the "
        "protected behavior fails closed on benign input."
    ),
    "missing_trust_boundary": (
        "Demonstrate a real trust-boundary crossing (unauthenticated, "
        "cross-user/tenant, or privilege escalation) via paired observations."
    ),
    "shortcut_privilege": (
        "Re-verify with an ordinary unprivileged/user identity instead of "
        "shortcut privileges (root/cdp/debugger/devtools)."
    ),
    "stubbed_components": (
        "Remove stubbed components and verify the full end-to-end upstream path."
    ),
}


def _is_valid_sha256(value: Any) -> bool:
    return bool(isinstance(value, str) and _SHA256_RE.fullmatch(value.strip()))


def _is_finding_confirmed(finding: Mapping[str, Any]) -> bool:
    status = str(finding.get("status") or "").strip().lower()
    if status:
        return status == "confirmed"
    return finding.get("verified") is True


def _has_chain_context(finding: Mapping[str, Any]) -> bool:
    if finding.get("isolated") is False:
        return True
    for key in _CHAIN_EXEMPT_KEYS:
        val = finding.get(key)
        if isinstance(val, str) and val.strip():
            return True
        if isinstance(val, (list, tuple, set)) and len(val) > 0:
            return True
    return False


def evaluate_finding_triage(finding: dict[str, Any]) -> dict[str, Any]:
    """Deterministically evaluate a finding record for quality and noise.

    Returns ``{verdict, score, failed_gates, reasons, remediation_hints}``
    where ``verdict`` is one of ``"pass"``, ``"needs_correlation"``,
    ``"downgrade_info"``, or ``"reject_noise"`` and ``score`` is an integer
    in ``0..100``.
    """
    record: Mapping[str, Any] = finding if isinstance(finding, Mapping) else {}
    text_parts = [
        str(record.get(field) or "")
        for field in ("title", "description", "evidence",
                      "verification_method", "impact", "category")
    ]
    tags = record.get("tags")
    if isinstance(tags, (list, tuple)):
        text_parts.extend(str(tag) for tag in tags)
    blob = " ".join(part for part in text_parts if part.strip())

    failed_gates: list[str] = []
    reasons: list[str] = []
    hints: list[str] = []

    def fail(gate: str, reason: str) -> None:
        if gate not in failed_gates:
            failed_gates.append(gate)
            reasons.append(reason)
            hint = _GATE_REMEDIATION.get(gate)
            if hint and hint not in hints:
                hints.append(hint)

    chained = _has_chain_context(record)
    is_confirmed = _is_finding_confirmed(record)

    # 1. Low-signal isolated informational items.
    if not chained:
        if _SELF_ONLY_NOISE_RE.search(blob) and not _SELF_ONLY_EXEMPT_RE.search(blob):
            fail("noise_self_only",
                 "self-only UI/client issue without cross-boundary victim impact")
        if _HEADER_NOISE_RE.search(blob) and not _HEADER_IMPACT_EXEMPT_RE.search(blob):
            fail("noise_informational_header",
                 "isolated missing generic HTTP security header without demonstrated impact")
        if _DNS_NOISE_RE.search(blob) and not _DNS_IMPACT_EXEMPT_RE.search(blob):
            fail("noise_dns_record",
                 "isolated missing DNS hygiene record (SPF/DMARC/CAA/DKIM/DNSSEC)")
        if _BANNER_NOISE_RE.search(blob) and not _BANNER_IMPACT_EXEMPT_RE.search(blob):
            fail("noise_version_banner",
                 "isolated server or technology version banner disclosure")
        if _COOKIE_NOISE_RE.search(blob) and not _COOKIE_IMPACT_EXEMPT_RE.search(blob):
            fail("noise_cookie_attribute",
                 "isolated cookie flag omission without demonstrated session impact")
        if _CORS_WILDCARD_NOISE_RE.search(blob) and not _CORS_IMPACT_EXEMPT_RE.search(blob):
            fail("noise_cors_wildcard",
                 "Access-Control-Allow-Origin: * cannot be used for credentialed "
                 "cross-origin reads in browsers (even with ACAC: true)")

    # 2. Speculative phrasing when marked confirmed.
    if is_confirmed:
        spec_match = _SPECULATIVE_RE.search(blob)
        if spec_match:
            fail(
                "speculative_language",
                f"confirmed finding contains speculative phrasing: {spec_match.group(0)!r}",
            )

    # 3. Receipt presence (evidence_sha256 & negative_control_sha256).
    ev_sha = str(record.get("evidence_sha256") or "").strip()
    neg_sha = str(record.get("negative_control_sha256") or "").strip()
    if not _is_valid_sha256(ev_sha):
        fail("missing_evidence_sha256",
             "missing or invalid SHA-256 evidence_sha256 receipt")
    if not _is_valid_sha256(neg_sha):
        fail("missing_negative_control_sha256",
             "missing or invalid SHA-256 negative_control_sha256 baseline receipt")
    elif _is_valid_sha256(ev_sha) and neg_sha.lower() == ev_sha.lower():
        fail("missing_negative_control_sha256",
             "negative_control_sha256 must differ from evidence_sha256")

    # 4. Shortcut privilege / stubbed verification checks.
    privilege = str(record.get("caller_privilege") or "").strip().lower()
    if privilege in SHORTCUT_PRIVILEGES:
        fail("shortcut_privilege",
             f"shortcut caller_privilege {privilege!r} requires unprivileged corroboration")
    stubbed = normalize_stubbed(record.get("stubbed_components"))
    if stubbed:
        fail("stubbed_components",
             "stubbed components present: " + ", ".join(stubbed))

    # 5. Trust boundary check (Rule TF-2).
    info_noise_gates = {
        "noise_cors_wildcard",
        "noise_informational_header",
        "noise_dns_record",
        "noise_version_banner",
        "noise_cookie_attribute",
    }
    explicit_self = record.get("self_only") is True or record.get("cross_boundary") is False
    text_self_only = bool(
        _SELF_OWNED_BOUNDARY_RE.search(blob)
        and not _CROSS_BOUNDARY_INDICATOR_RE.search(blob)
    )
    if explicit_self or text_self_only or "noise_self_only" in failed_gates:
        fail("missing_trust_boundary",
             "observation affects only self-owned state without a trust-boundary crossing")
    elif any(gate in info_noise_gates for gate in failed_gates):
        fail("missing_trust_boundary",
             "informational metadata without a demonstrated trust-boundary crossing")

    # Score calculation (0..100).
    score = 100
    for gate in failed_gates:
        score -= _GATE_PENALTIES.get(gate, 15)
    score = max(0, min(100, score))

    # Verdict selection.
    gate_set = set(failed_gates)
    has_info_noise = bool(gate_set & info_noise_gates)
    if "noise_self_only" in gate_set:
        verdict = "reject_noise"
    elif (
        "missing_trust_boundary" in gate_set
        and not has_info_noise
    ):
        verdict = "reject_noise"
    elif has_info_noise:
        if (
            is_confirmed
            and "speculative_language" in gate_set
            and "missing_evidence_sha256" in gate_set
        ):
            verdict = "reject_noise"
        else:
            verdict = "downgrade_info"
    elif "speculative_language" in gate_set and "missing_evidence_sha256" in gate_set:
        verdict = "reject_noise"
    elif failed_gates:
        verdict = "needs_correlation"
    else:
        verdict = "pass"

    return {
        "verdict": verdict,
        "score": int(score),
        "failed_gates": failed_gates,
        "reasons": reasons,
        "remediation_hints": hints,
    }


def audit_findings_triage(findings: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate a sequence of finding records and return a summary audit."""
    verdict_counts: dict[str, int] = {
        "pass": 0,
        "needs_correlation": 0,
        "downgrade_info": 0,
        "reject_noise": 0,
    }
    items: list[dict[str, Any]] = []
    confirmed_flagged = 0
    for raw in findings:
        if not isinstance(raw, Mapping):
            continue
        finding = dict(raw)
        evaluation = evaluate_finding_triage(finding)
        verdict = evaluation["verdict"]
        verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1
        if _is_finding_confirmed(finding) and verdict != "pass":
            confirmed_flagged += 1
        items.append({
            "finding_id": str(finding.get("id") or ""),
            "title": str(finding.get("title") or ""),
            "severity": str(finding.get("severity") or "info"),
            "status": str(finding.get("status") or "held"),
            **evaluation,
        })
    return {
        "total": len(items),
        "verdicts": verdict_counts,
        "confirmed_flagged": confirmed_flagged,
        "items": items,
    }


# ---------------------------------------------------------------------------
# 2. Exact FIRST.org CVSS v3.1 Base Score Calculator & Consistency Checker
# ---------------------------------------------------------------------------

_CVSS31_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_CVSS31_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS31_AC = {"L": 0.77, "H": 0.44}
_CVSS31_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS31_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_CVSS31_UI = {"N": 0.85, "R": 0.62}
_CVSS31_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

_CVSS31_ALLOWED: dict[str, set[str]] = {
    "AV": set(_CVSS31_AV),
    "AC": set(_CVSS31_AC),
    "PR": set(_CVSS31_PR_UNCHANGED),
    "UI": set(_CVSS31_UI),
    "S": {"U", "C"},
    "C": set(_CVSS31_CIA),
    "I": set(_CVSS31_CIA),
    "A": set(_CVSS31_CIA),
}


def _cvss31_roundup(value: float) -> float:
    """FIRST.org CVSS v3.1 Appendix A Roundup to 1 decimal place."""
    int_input = math.floor(value * 100_000.0 + 0.5)
    if int_input % 10_000 == 0:
        return int_input / 100_000.0
    return (math.floor(int_input / 10_000) + 1) / 10.0


def _cvss31_severity(score: float) -> str:
    if score <= 0.0:
        return "None"
    if score <= 3.9:
        return "Low"
    if score <= 6.9:
        return "Medium"
    if score <= 8.9:
        return "High"
    return "Critical"


def parse_and_score_cvss31(vector: str) -> dict[str, Any]:
    """Validate and score a FIRST.org CVSS v3.1 Base Score vector string."""
    if not isinstance(vector, str) or not vector:
        raise ValueError("CVSS v3.1 vector must be a non-empty string")
    if vector != vector.strip() or any(ch.isspace() for ch in vector):
        raise ValueError("CVSS v3.1 vector must not contain whitespace")
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError("CVSS v3.1 vector must start with 'CVSS:3.1/'")

    body = vector[len("CVSS:3.1/"):]
    parts = body.split("/")
    if len(parts) != len(_CVSS31_ORDER):
        raise ValueError(
            "CVSS v3.1 base vector must contain exactly 8 metrics "
            "(AV, AC, PR, UI, S, C, I, A)"
        )

    metrics: dict[str, str] = {}
    for expected_key, part in zip(_CVSS31_ORDER, parts):
        if ":" not in part:
            raise ValueError(f"invalid CVSS metric segment: {part!r}")
        key, val = part.split(":", 1)
        if key != expected_key:
            raise ValueError(
                f"expected metric {expected_key} at position {len(metrics) + 1}, got {key!r}"
            )
        if not val or val not in _CVSS31_ALLOWED[key]:
            raise ValueError(f"invalid value {val!r} for CVSS metric {key}")
        metrics[key] = val

    scope_changed = metrics["S"] == "C"
    av = _CVSS31_AV[metrics["AV"]]
    ac = _CVSS31_AC[metrics["AC"]]
    pr = (_CVSS31_PR_CHANGED if scope_changed else _CVSS31_PR_UNCHANGED)[metrics["PR"]]
    ui = _CVSS31_UI[metrics["UI"]]
    c_val = _CVSS31_CIA[metrics["C"]]
    i_val = _CVSS31_CIA[metrics["I"]]
    a_val = _CVSS31_CIA[metrics["A"]]

    isc_base = 1.0 - ((1.0 - c_val) * (1.0 - i_val) * (1.0 - a_val))
    if scope_changed:
        impact = 7.52 * (isc_base - 0.029) - 3.25 * ((isc_base - 0.02) ** 15)
    else:
        impact = 6.42 * isc_base

    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0.0:
        base_score = 0.0
    elif scope_changed:
        base_score = _cvss31_roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        base_score = _cvss31_roundup(min(impact + exploitability, 10.0))

    return {
        "vector": vector,
        "version": "3.1",
        "base_score": base_score,
        "severity": _cvss31_severity(base_score),
        "impact_score": round(max(0.0, impact), 1),
        "exploitability_score": round(exploitability, 1),
        "scope_changed": scope_changed,
        "metrics": metrics,
    }


_AUTH_REQUIRED_TEXT_RE = re.compile(
    r"\b(?:authenticated[- ]only|requires?\s+auth(?:entication)?|"
    r"logged[- ]in\s+user|valid\s+session\s+required)\b",
    re.I,
)
_UNAUTH_TEXT_RE = re.compile(
    r"\b(?:unauthenticated|without\s+authentication|anonymous\s+access)\b",
    re.I,
)
_INTERACTION_TEXT_RE = re.compile(
    r"\b(?:reflected\s+xss|dom\s+xss|\bcsrf\b|cross[- ]site\s+request\s+forgery|"
    r"clickjacking|open\s+redirect|self[- ]xss|"
    r"user\s+(?:must|has\s+to)\s+click|victim\s+clicks)\b",
    re.I,
)
_XSS_TEXT_RE = re.compile(r"\b(?:xss|cross[- ]site\s+scripting)\b", re.I)
_LOCAL_TEXT_RE = re.compile(
    r"\b(?:local\s+privilege\s+escalation|requires?\s+local\s+(?:shell|access)|"
    r"physical\s+access)\b",
    re.I,
)
_CONFIDENTIALITY_TEXT_RE = re.compile(
    r"\b(?:information\s+disclosure|data\s+exposure|arbitrary\s+file\s+read|"
    r"credential\s+leak|sensitive\s+data|idor|bola)\b",
    re.I,
)
_INTEGRITY_TEXT_RE = re.compile(
    r"\b(?:xss|cross[- ]site\s+scripting|csrf|arbitrary\s+file\s+write|"
    r"data\s+tampering|authentication\s+bypass|sql\s+injection)\b",
    re.I,
)

_SEVERITY_TO_CVSS = {
    "info": "None",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}


def check_cvss_consistency(vector: str, finding: dict[str, Any]) -> list[str]:
    """Flag deterministic mismatches between a CVSS v3.1 vector and a finding."""
    parsed = parse_and_score_cvss31(vector)
    metrics = parsed["metrics"]
    record: Mapping[str, Any] = finding if isinstance(finding, Mapping) else {}
    text = " ".join(
        str(record.get(field) or "")
        for field in ("title", "description", "evidence", "verification_method", "impact")
    )
    mismatches: list[str] = []

    privilege = str(record.get("caller_privilege") or "").strip().lower()
    if metrics["PR"] == "N" and (
        privilege in {"user", "admin", "root"}
        or (_AUTH_REQUIRED_TEXT_RE.search(text) and not _UNAUTH_TEXT_RE.search(text))
    ):
        mismatches.append(
            "PR:N conflicts with authenticated finding context "
            f"(caller_privilege={privilege or 'authenticated'})"
        )
    if metrics["PR"] in {"L", "H"} and privilege == "anonymous" and _UNAUTH_TEXT_RE.search(text):
        mismatches.append(
            f"PR:{metrics['PR']} conflicts with unauthenticated/anonymous finding"
        )
    if metrics["PR"] in {"N", "L"} and privilege == "admin":
        mismatches.append(
            f"PR:{metrics['PR']} may understate required administrative privilege"
        )

    if metrics["UI"] == "N" and _INTERACTION_TEXT_RE.search(text):
        mismatches.append(
            "UI:N conflicts with user-interaction finding class (XSS/CSRF/clickjacking/redirect)"
        )

    if metrics["S"] == "U" and _XSS_TEXT_RE.search(text):
        mismatches.append(
            "S:U conflicts with XSS (browser victim scope normally requires S:C)"
        )

    if metrics["AV"] == "N" and _LOCAL_TEXT_RE.search(text):
        mismatches.append(
            "AV:N conflicts with local/physical access precondition"
        )
    if metrics["AV"] in {"L", "P"} and ("http://" in text.lower() or "https://" in text.lower()) and not _LOCAL_TEXT_RE.search(text):
        mismatches.append(
            f"AV:{metrics['AV']} conflicts with network/HTTP-accessible finding"
        )

    if metrics["C"] == "N" and _CONFIDENTIALITY_TEXT_RE.search(text):
        mismatches.append("C:N conflicts with data-disclosure finding description")
    if metrics["I"] == "N" and _INTEGRITY_TEXT_RE.search(text):
        mismatches.append("I:N conflicts with integrity/execution/CSRF finding description")

    declared_sev = str(record.get("severity") or "").strip().lower()
    if declared_sev in _SEVERITY_TO_CVSS:
        expected_rating = _SEVERITY_TO_CVSS[declared_sev]
        actual_rating = parsed["severity"]
        if expected_rating != actual_rating:
            mismatches.append(
                f"declared severity {declared_sev!r} conflicts with CVSS rating "
                f"{actual_rating!r} ({parsed['base_score']})"
            )

    return mismatches


# ---------------------------------------------------------------------------
# 3. Deterministic Multi-Finding Risk Correlator
# ---------------------------------------------------------------------------

_REDIRECT_TEXT_RE = re.compile(
    r"\b(?:open\s+redirect|unvalidated\s+redirect|redirect\s+behavior|"
    r"arbitrary\s+redirect|redirects?\s+to|location\s+header\s+controlled|"
    r"30[12378]\s+redirect)\b",
    re.I,
)
_REDIRECT_PARAM_NAMES = frozenset({
    "next", "redirect", "redirect_url", "return", "return_to", "returnto",
    "continue", "goto", "dest", "destination", "target", "url",
})

_OAUTH_TEXT_RE = re.compile(
    r"(?:/oauth2?(?:/callback|/authorize)?|/oidc(?:/callback)?|/auth/callback|"
    r"/sso/callback|/callback\b|/authorize\b|"
    r"\boauth\b|\boidc\b|\bauthorization\s+code\b|\baccess_token\b|\bid_token\b|"
    r"\bresponse_type=(?:code|token)\b|\bredirect_uri\b)",
    re.I,
)

_CORS_TEXT_RE = re.compile(
    r"\b(?:permissive\s+cors|wildcard\s+cors|cors\s+misconfig(?:uration)?|"
    r"reflects?\s+(?:arbitrary\s+)?origin|arbitrary\s+origin|"
    r"access-control-allow-origin)\b",
    re.I,
)
_CORS_HIGH_TEXT_RE = re.compile(
    r"\b(?:access-control-allow-credentials\s*:\s*true|"
    r"with\s+credentials|reflects?\s+(?:arbitrary\s+)?origin|null\s+origin)\b",
    re.I,
)
_AUTH_API_TEXT_RE = re.compile(
    r"\b(?:"
    r"authenticated\s+(?:api|endpoint|route)|"
    r"requires?\s+auth(?:entication)?|"
    r"bearer\s+token|session\s+cookie|logged[- ]in\s+user"
    r")\b",
    re.I,
)

_REFLECTION_TEXT_RE = re.compile(
    r"\b(?:reflected\s+xss|self[- ]xss|dom\s+xss|\bxss\b|cross[- ]site\s+scripting|"
    r"client[- ]side\s+reflection|input\s+reflection|html\s+reflection|"
    r"reflects?\s+(?:query|input|parameter|unescaped)|unescaped\s+reflection|"
    r"dom\s+sink|innerhtml|html\s+injection)\b",
    re.I,
)
_MISSING_CSRF_TEXT_RE = re.compile(
    r"\b(?:missing\s+(?:anti[- ])?csrf|no\s+(?:anti[- ])?csrf|"
    r"without\s+(?:anti[- ])?csrf|lacks?\s+(?:anti[- ])?csrf|"
    r"csrf\s+(?:token\s+)?(?:missing|absent|not\s+(?:validated|enforced|checked))|"
    r"csrf\s+protection\s+missing|samesite\s*=\s*none)\b",
    re.I,
)
_POST_FORM_RE = re.compile(r"<form\b[^>]*method\s*=\s*['\"]?post\b", re.I)
_CSRF_FIELD_RE = re.compile(r"(?:csrf|xsrf|_token|authenticity_token)", re.I)

_ID_DISCLOSURE_RE = re.compile(
    r"\b(?:"
    r"identifier\s+disclosure|id\s+disclosure|"
    r"(?:exposes?|leaks?|discloses?|returns?)\s+"
    r"(?:(?:internal|sequential|predictable|numeric|public|raw)\s+){0,2}"
    r"(?:user_?id|account_?id|tenant_?id|org_?id|order_?id|invoice_?id|"
    r"object_?id|uuid|user\s+ids?|internal\s+ids?)|"
    r"(?:sequential|predictable|enumerable)\s+"
    r"(?:(?:user|account|order|tenant|org|object)[_ ]?)?ids?|"
    r"uuidv?1?\s+disclosure|"
    r"(?:user|account|id)\s+enumeration"
    r")\b",
    re.I,
)
_ID_JSON_KEY_RE = re.compile(
    r'"(?:user_id|account_id|tenant_id|org_id|order_id|invoice_id)"\s*:',
    re.I,
)
_ACCESS_ROUTE_RE = re.compile(
    r"(?:\b(?:access[- ]controlled|authorization[- ]gated|protected\s+(?:route|endpoint)|"
    r"requires?\s+authorization|\bidor\b|\bbola\b|\bbfla\b|\b403\b|\b401\b)\b|"
    r"/(?:users?|accounts?|orders?|invoices?|tenants?|orgs?|admin)/"
    r"(?:\{[^}]+\}|:[a-z_]+|\d+))",
    re.I,
)

_HEADER_REFLECT_RE = re.compile(
    r"\b(?:header\s+reflection|unkeyed\s+header|"
    r"reflects?\s+(?:x-forwarded-host|x-forwarded-for|x-host|x-original-url|"
    r"x-rewrite-url|forwarded|host)\b|"
    r"host\s+header\s+(?:injection|reflection)|"
    r"(?:x-forwarded-host|x-host|x-original-url|x-rewrite-url)\s+reflected)\b",
    re.I,
)
_CACHE_TEXT_RE = re.compile(
    r"\b(?:cached\s+(?:dynamic\s+)?response|web\s+cache|cache\s+hit|"
    r"x-cache\s*:\s*hit|cf-cache-status\s*:\s*hit|"
    r"cache-control\s*:\s*public|cacheable\s+dynamic)\b",
    re.I,
)

_OUTBOUND_URL_PARAM_RE = re.compile(
    r"(?:\b(?:outbound\s+(?:url|request|fetch)|server[- ]side\s+fetch|\bssrf\b|"
    r"webhook\s+url|callback_url|fetch_url|import_url|proxy_url|avatar_url|"
    r"image_url|target_url|feed_url)\b|"
    r"[?&](?:url|uri|webhook|callback_url|fetch|fetch_url|import_url|"
    r"proxy_url|avatar_url|image_url|target_url|feed_url)=)",
    re.I,
)
_INTERNAL_HOST_RE = re.compile(
    r"(?:"
    r"169\.254\.169\.254|"
    r"metadata\.google\.internal|"
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|"
    r"192\.168\.\d{1,3}\.\d{1,3})\b|"
    r"[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:internal|local|svc\.cluster\.local)\b|"
    r"\b(?:internal\s+(?:host|service|network|endpoint|ip)|"
    r"metadata\s+(?:endpoint|service)|private\s+(?:ip|network)|"
    r"localhost|127\.0\.0\.1)\b"
    r")",
    re.I,
)
_COOKIE_NO_HTTPONLY_TEXT_RE = re.compile(
    r"\b(?:session\s+cookie\s+(?:missing|without|lacks?)\s+httponly|"
    r"missing\s+httponly\s+(?:flag|attribute)|without\s+httponly)\b",
    re.I,
)

_PRIORITY_RANK = {"high": 0, "medium": 1}


def _event_in_run(event: Any, run_id: str | None) -> bool:
    if not run_id:
        return True
    payload = getattr(event, "payload", None) or {}
    return payload.get("run_id") in (None, "", run_id)


def _extract_host_path(url: str) -> tuple[str, str, list[str]]:
    if not url:
        return "", "", []
    try:
        parsed = urlsplit(url)
    except ValueError:
        return "", "", []
    host = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path or "/"
    params = [name.lower() for name, _val in parse_qsl(parsed.query, keep_blank_values=True) if name]
    return host, path, params


def _extract_url_from_text(text: str) -> str:
    match = re.search(r"https?://[^\s'\"<>)]+", text)
    if match:
        return match.group(0).rstrip(".,;:")
    return ""


def _hosts_compatible(host_a: str, host_b: str, *, allow_cross_host: bool = False) -> bool:
    if allow_cross_host or not host_a or not host_b:
        return True
    if host_a == host_b:
        return True
    if host_a.endswith("." + host_b) or host_b.endswith("." + host_a):
        return True
    parts_a = host_a.split(".")
    parts_b = host_b.split(".")
    if len(parts_a) >= 2 and len(parts_b) >= 2:
        if parts_a[-2:] == parts_b[-2:] and not parts_a[-1].isdigit():
            return True
    return False


def _header_map(headers: Any) -> dict[str, str]:
    if not isinstance(headers, Mapping):
        return {}
    return {str(k).lower(): str(v) for k, v in headers.items()}


def _build_observations(events: list[Any]) -> list[dict[str, Any]]:
    quarantined_intents: set[Any] = set()
    upgraded_by_id: dict[str, dict[str, Any]] = {}
    for ev in events:
        etype = getattr(ev, "event_type", "")
        payload = getattr(ev, "payload", None) or {}
        if etype == "honeypot.findings_quarantined" and payload.get("intent_id"):
            quarantined_intents.add(payload.get("intent_id"))
        elif etype == "hunt.finding_upgraded":
            orig = str(payload.get("duplicate_of") or "")
            if orig:
                upgraded_by_id[orig] = payload

    observations: list[dict[str, Any]] = []
    for ev in events:
        etype = getattr(ev, "event_type", "")
        if etype not in {"hunt.finding", "hunt.fact", "hunt.tool_result"}:
            continue
        payload = getattr(ev, "payload", None) or {}
        ev_id = str(getattr(ev, "event_id", "") or f"seq:{getattr(ev, 'seq', 0)}")
        seq = int(getattr(ev, "seq", 0) or 0)

        if etype == "hunt.finding":
            if str(payload.get("status") or "") == "suspected_decoy":
                continue
            intent_id = payload.get("intent_id")
            if intent_id is not None and intent_id in quarantined_intents:
                continue
            fid = str(payload.get("id") or "")
            merged = {**payload, **upgraded_by_id.get(fid, {})} if fid else payload
            title = str(merged.get("title") or "")
            desc = str(merged.get("description") or "")
            ev_text = str(merged.get("evidence") or "")
            method = str(merged.get("verification_method") or "")
            replay = merged.get("replay_request")
            url = str(merged.get("url") or (replay.get("url") if isinstance(replay, dict) else "") or "")
            if not url:
                url = _extract_url_from_text(" ".join([title, desc, ev_text]))
            host, path, params = _extract_host_path(url)
            full_text = " ".join(p for p in (title, desc, ev_text, method, str(merged.get("endpoint") or "")) if p)
            observations.append({
                "event_id": ev_id,
                "seq": seq,
                "event_type": etype,
                "summary": (title or desc or fid or ev_id)[:120],
                "text": full_text,
                "body": ev_text,
                "url": url,
                "host": host,
                "path": path,
                "params": params,
                "headers": {},
                "status_code": 0,
                "identity": str(merged.get("caller_privilege") or ""),
            })
        elif etype == "hunt.fact":
            text = str(payload.get("text") or "")
            endpoint = str(payload.get("endpoint") or "")
            source = str(payload.get("source") or "")
            url = str(payload.get("url") or "")
            if not url:
                url = _extract_url_from_text(" ".join([endpoint, text]))
            host, path, params = _extract_host_path(url)
            if not path and endpoint.startswith("/"):
                path = endpoint.split("?", 1)[0]
            try:
                status_code = int(payload.get("status") or 0)
            except (TypeError, ValueError):
                status_code = 0
            observations.append({
                "event_id": ev_id,
                "seq": seq,
                "event_type": etype,
                "summary": (text or endpoint or ev_id)[:120],
                "text": " ".join(p for p in (text, endpoint, source, str(payload.get("quote") or "")) if p),
                "body": "",
                "url": url,
                "host": host,
                "path": path,
                "params": params,
                "headers": {},
                "status_code": status_code,
                "identity": str(payload.get("identity") or ""),
            })
        elif etype == "hunt.tool_result":
            tool = str(payload.get("tool") or "")
            res = payload.get("result")
            res_map: Mapping[str, Any] = res if isinstance(res, Mapping) else payload
            url = str(res_map.get("url") or payload.get("url") or "")
            host, path, params = _extract_host_path(url)
            headers = _header_map(res_map.get("headers") or payload.get("headers"))
            body = str(res_map.get("body") or payload.get("body") or "")
            try:
                status_code = int(res_map.get("status") or 0)
            except (TypeError, ValueError):
                status_code = 0
            identity = str(res_map.get("identity") or payload.get("identity") or "")
            header_text = " ".join(f"{k}: {v}" for k, v in sorted(headers.items()))
            text = " ".join(p for p in (tool, url, header_text, body[:4000]) if p)
            summary = f"{tool or 'tool'} {status_code or ''} {path or url}".strip()[:120]
            observations.append({
                "event_id": ev_id,
                "seq": seq,
                "event_type": etype,
                "summary": summary or ev_id,
                "text": text,
                "body": body,
                "url": url,
                "host": host,
                "path": path,
                "params": params,
                "headers": headers,
                "status_code": status_code,
                "identity": identity,
            })

    return observations


def _classify_observation_roles(obs: dict[str, Any]) -> dict[str, Any]:
    """Compute analytical role flags for one normalized observation."""
    text = obs["text"]
    body = obs["body"]
    url = obs["url"]
    path = obs["path"]
    headers = obs["headers"]
    status = obs["status_code"]
    identity = obs["identity"].strip().lower()
    etype = obs["event_type"]

    # Redirect behavior
    location = headers.get("location", "")
    is_redirect_status = 300 <= status < 400 and bool(location)
    has_redirect_param = bool(set(obs["params"]) & _REDIRECT_PARAM_NAMES)
    redirect_signal = bool(
        _REDIRECT_TEXT_RE.search(text)
        or (is_redirect_status and (has_redirect_param or "http" in location.lower()))
    )

    # OAuth / SSO callback route
    oauth_signal = bool(_OAUTH_TEXT_RE.search(" ".join([url, path, text])))

    # Permissive CORS
    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    cors_header_permissive = bool(
        acao in {"*", "null"}
        or (acao.startswith(("http://", "https://")) and acac == "true")
    )
    cors_signal = bool(cors_header_permissive or _CORS_TEXT_RE.search(text))
    cors_high = bool(
        acac == "true" or _CORS_HIGH_TEXT_RE.search(text)
    )

    # Authenticated API endpoint
    is_unauth_text = bool(_UNAUTH_TEXT_RE.search(text))
    is_authed_identity = bool(identity and identity not in {"anonymous", "anon", "none"})
    api_path = bool(re.search(r"/(?:api|v\d+|graphql|account|profile|me|orders|user)\b", path, re.I))
    auth_api_signal = bool(
        (not is_unauth_text and _AUTH_API_TEXT_RE.search(" ".join([path, text])))
        or (is_authed_identity and (api_path or status == 200))
    )

    # Client-side reflection
    reflection_signal = bool(_REFLECTION_TEXT_RE.search(text))
    if not reflection_signal and etype == "hunt.tool_result" and body:
        ctype = headers.get("content-type", "").lower()
        if ("html" in ctype or "<html" in body[:500].lower()) and url:
            for _name, val in parse_qsl(urlsplit(url).query):
                if len(val) >= 4 and val in body:
                    reflection_signal = True
                    break

    # Missing CSRF token
    csrf_signal = bool(_MISSING_CSRF_TEXT_RE.search(text))
    if not csrf_signal and body and _POST_FORM_RE.search(body) and not _CSRF_FIELD_RE.search(body):
        csrf_signal = True
    if not csrf_signal and "set-cookie" in headers and "samesite=none" in headers["set-cookie"].lower():
        csrf_signal = True

    # Identifier disclosure & access-controlled route
    id_disclosure_signal = bool(
        _ID_DISCLOSURE_RE.search(text)
        or (etype == "hunt.tool_result" and _ID_JSON_KEY_RE.search(body))
    )
    access_route_signal = bool(
        _ACCESS_ROUTE_RE.search(" ".join([path, text]))
        or status in {401, 403}
    )

    # Header reflection & cached dynamic response
    header_reflect_signal = bool(_HEADER_REFLECT_RE.search(text))
    cache_control = headers.get("cache-control", "").lower()
    x_cache = headers.get("x-cache", "").lower()
    cf_cache = headers.get("cf-cache-status", "").lower()
    try:
        age_val = int(headers.get("age", "0") or 0)
    except ValueError:
        age_val = 0
    not_private = "no-store" not in cache_control and "private" not in cache_control
    cached_headers = bool(
        ("hit" in x_cache)
        or ("hit" in cf_cache)
        or (age_val > 0 and not_private)
        or ("public" in cache_control and "max-age=" in cache_control and "max-age=0" not in cache_control)
    )
    cached_dynamic_signal = bool(cached_headers or _CACHE_TEXT_RE.search(text))

    # Outbound URL parameter & internal host reference
    outbound_url_signal = bool(_OUTBOUND_URL_PARAM_RE.search(" ".join([url, text])))
    # For tool_result, inspect response body/headers (excluding request's own loopback URL host)
    # so tests running against 127.0.0.1 do not self-trigger SSRF false positives.
    if etype == "hunt.tool_result":
        internal_scan_text = " ".join(
            [body, headers.get("location", ""), headers.get("x-backend-host", "")]
        )
    else:
        stripped_url = text.replace(url, "") if url else text
        internal_scan_text = stripped_url
    internal_host_signal = bool(_INTERNAL_HOST_RE.search(internal_scan_text))

    # Cookie missing HttpOnly
    set_cookie = headers.get("set-cookie", "").lower()
    cookie_no_httponly = bool(
        _COOKIE_NO_HTTPONLY_TEXT_RE.search(text)
        or ("set-cookie" in headers and "httponly" not in set_cookie and (
            "session" in set_cookie or "sid=" in set_cookie or "auth" in set_cookie
        ))
    )

    return {
        "redirect_behavior": redirect_signal,
        "oauth_callback": oauth_signal,
        "permissive_cors": cors_signal,
        "cors_high": cors_high,
        "authenticated_api": auth_api_signal,
        "client_reflection": reflection_signal,
        "missing_csrf": csrf_signal,
        "id_disclosure": id_disclosure_signal,
        "access_route": access_route_signal,
        "header_reflection": header_reflect_signal,
        "cached_dynamic": cached_dynamic_signal,
        "outbound_url_param": outbound_url_signal,
        "internal_host_ref": internal_host_signal,
        "cookie_no_httponly": cookie_no_httponly,
    }


_CORRELATION_PATTERNS: tuple[dict[str, Any], ...] = (
    {
        "pattern": "oauth_redirect_token_theft",
        "left": "redirect_behavior",
        "right": "oauth_callback",
        "priority": lambda _la, _rb: "high",
        "cross_host": False,
        "verification_step": (
            "Test whether the redirect endpoint is accepted as an OAuth "
            "redirect_uri (or follows post-auth redirect) to leak authorization "
            "codes or tokens to an attacker-controlled host, using strict "
            "exact-match redirect_uri rejection as negative control."
        ),
    },
    {
        "pattern": "cors_authenticated_api_leak",
        "left": "permissive_cors",
        "right": "authenticated_api",
        "priority": lambda la, _rb: "high" if la.get("cors_high") else "medium",
        "cross_host": False,
        "verification_step": (
            "Send an authenticated request to the API endpoint with an untrusted "
            "Origin header and check whether Access-Control-Allow-Origin reflects "
            "the origin with Access-Control-Allow-Credentials: true; compare "
            "against an unauthenticated baseline as negative control."
        ),
    },
    {
        "pattern": "reflection_missing_csrf_chain",
        "left": "client_reflection",
        "right": "missing_csrf",
        "priority": lambda _la, _rb: "high",
        "cross_host": False,
        "verification_step": (
            "Verify whether the missing anti-CSRF control forces a victim into "
            "the reflected/self-XSS context (e.g., cross-origin state/login CSRF) "
            "or whether client-side script execution triggers state changes "
            "without CSRF token validation."
        ),
    },
    {
        "pattern": "identifier_disclosure_access_control",
        "left": "id_disclosure",
        "right": "access_route",
        "priority": lambda _la, _rb: "high",
        "cross_host": False,
        "verification_step": (
            "Test horizontal and vertical authorization on the access-controlled "
            "route with two distinct authenticated identities substituting "
            "disclosed foreign identifiers, verifying own-resource success vs "
            "foreign-resource denial as negative control."
        ),
    },
    {
        "pattern": "header_reflection_cache_poisoning",
        "left": "header_reflection",
        "right": "cached_dynamic",
        "priority": lambda _la, _rb: "high",
        "cross_host": False,
        "verification_step": (
            "Send a cache-buster query request carrying a benign canary in the "
            "reflected unkeyed header, then replay the URL without that header "
            "from an anonymous session to test for cached poisoning."
        ),
    },
    {
        "pattern": "outbound_url_ssrf_internal_host",
        "left": "outbound_url_param",
        "right": "internal_host_ref",
        "priority": lambda _la, _rb: "high",
        "cross_host": True,
        "verification_step": (
            "Probe the outbound URL parameter with a benign OOB canary first, "
            "then test whether internal host/metadata references produce "
            "reachability or distinct error differentials versus a non-routable "
            "negative control domain."
        ),
    },
    {
        "pattern": "xss_non_httponly_session_hijack",
        "left": "client_reflection",
        "right": "cookie_no_httponly",
        "priority": lambda _la, _rb: "high",
        "cross_host": False,
        "verification_step": (
            "Confirm executable script context on the reflected endpoint and "
            "verify whether document.cookie exposes the session identifier "
            "without HttpOnly protection."
        ),
    },
)


def detect_chain_opportunities(
    store: Any,
    run_id: str | None = None,
    *,
    events: list[Any] | None = None,
) -> list[dict[str, Any]]:
    """Correlate findings, facts, and tool results into candidate chains.

    Purely analytical and read-only: emitted entries always have
    ``status="candidate"`` and are never auto-confirmed.
    """
    if events is None:
        if hasattr(store, "events_by_type"):
            events = store.events_by_type([
                "hunt.finding",
                "hunt.finding_upgraded",
                "honeypot.findings_quarantined",
                "hunt.fact",
                "hunt.tool_result",
            ])
        else:
            events = store.list_events(limit=1_000_000)

    filtered = [ev for ev in events if _event_in_run(ev, run_id)]
    observations = _build_observations(filtered)
    roles = [_classify_observation_roles(obs) for obs in observations]

    candidates: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, tuple[str, str]]] = set()

    for idx_a, obs_a in enumerate(observations):
        role_a = roles[idx_a]
        for idx_b, obs_b in enumerate(observations):
            if idx_a == idx_b or obs_a["event_id"] == obs_b["event_id"]:
                continue
            role_b = roles[idx_b]
            for spec in _CORRELATION_PATTERNS:
                left_key = spec["left"]
                right_key = spec["right"]
                if not (role_a[left_key] and role_b[right_key]):
                    continue
                if not _hosts_compatible(
                    obs_a["host"], obs_b["host"],
                    allow_cross_host=bool(spec["cross_host"]),
                ):
                    continue
                pair_ids = sorted([obs_a["event_id"], obs_b["event_id"]])
                dedupe_key = (spec["pattern"], (pair_ids[0], pair_ids[1]))
                if dedupe_key in seen_pairs:
                    continue
                seen_pairs.add(dedupe_key)
                digest = hashlib.sha256(
                    f"{spec['pattern']}|{pair_ids[0]}|{pair_ids[1]}".encode("utf-8")
                ).hexdigest()[:12]
                priority = spec["priority"](role_a, role_b)
                candidates.append({
                    "chain_id": f"chain-{digest}",
                    "pattern": spec["pattern"],
                    "primitives": [
                        f"{left_key}: {obs_a['summary']}",
                        f"{right_key}: {obs_b['summary']}",
                    ],
                    "priority": priority,
                    "verification_step": spec["verification_step"],
                    "supporting_event_ids": [obs_a["event_id"], obs_b["event_id"]],
                    "status": "candidate",
                })

    candidates.sort(
        key=lambda item: (
            _PRIORITY_RANK.get(item["priority"], 99),
            item["pattern"],
            item["chain_id"],
        )
    )
    return candidates[:100]


# ---------------------------------------------------------------------------
# 4. CLI Integration Helpers (ready for cli.py wiring)
# ---------------------------------------------------------------------------

def add_triage_parser(sub: argparse._SubParsersAction[Any]) -> None:
    """Register the ``lasr triage`` subcommand parser."""
    triage = sub.add_parser(
        "triage",
        help="audit finding quality, score CVSS v3.1 vectors, and detect chain candidates",
    )
    triage.add_argument("--db", default="lasr.db",
                        help="SQLite event/evidence database path")
    triage.add_argument("--run-id", default=None,
                        help="run id (default: latest hunt run)")
    triage.add_argument("--cvss", metavar="VECTOR", default=None,
                        help="validate and score a CVSS v3.1 vector string")
    triage.add_argument("--json", action="store_true",
                        help="emit triage audit, CVSS result, and chain candidates as JSON")


def _extract_run_findings(events: list[Any], run_id: str) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for event in events:
        if not _event_in_run(event, run_id):
            continue
        etype = getattr(event, "event_type", "")
        payload = getattr(event, "payload", None) or {}
        if etype == "hunt.finding":
            fid = str(payload.get("id") or f"finding:{getattr(event, 'seq', 0)}")
            record = {**payload, "id": fid}
            if fid not in by_id:
                order.append(fid)
            by_id[fid] = record
        elif etype == "hunt.finding_upgraded":
            orig = str(payload.get("duplicate_of") or "")
            existing = by_id.get(orig)
            if existing is not None:
                existing.update({k: v for k, v in payload.items() if k != "duplicate_of"})
                existing["status"] = "confirmed"
        elif etype == "honeypot.findings_quarantined":
            intent_id = payload.get("intent_id")
            for rec in by_id.values():
                if rec.get("intent_id") == intent_id and rec.get("status") == "confirmed":
                    rec["status"] = "suspected_decoy"
    return [by_id[fid] for fid in order]


def cmd_triage(args: argparse.Namespace) -> None:
    """Execute ``lasr triage`` against a CVSS vector and/or an EventStore database."""
    cvss_result: dict[str, Any] | None = None
    cvss_arg = getattr(args, "cvss", None)
    if cvss_arg:
        try:
            cvss_result = parse_and_score_cvss31(cvss_arg)
        except ValueError as exc:
            print(f"lasr triage: {exc}", file=sys.stderr)
            raise SystemExit(2) from exc

    db_path = Path(getattr(args, "db", "lasr.db"))
    run_id_arg = getattr(args, "run_id", None)
    json_mode = bool(getattr(args, "json", False))

    if cvss_result is not None and not db_path.exists() and not run_id_arg:
        payload: dict[str, Any] = {"cvss": cvss_result}
        if json_mode:
            print(json.dumps(payload, indent=2, sort_keys=True))
            return
        print(
            f"CVSS v3.1: {cvss_result['base_score']} ({cvss_result['severity']}) "
            f"{cvss_result['vector']}"
        )
        print(
            f"  Impact: {cvss_result['impact_score']}  "
            f"Exploitability: {cvss_result['exploitability_score']}  "
            f"Scope changed: {cvss_result['scope_changed']}"
        )
        return

    store = EventStore(db_path)
    try:
        events = store.list_events(limit=1_000_000)
        selected_run = select_run_id(events, run_id_arg)
        findings = _extract_run_findings(events, selected_run)
        audit = audit_findings_triage(findings)
        chains = detect_chain_opportunities(store, selected_run, events=events)
    finally:
        store.close()

    output: dict[str, Any] = {
        "run_id": selected_run,
        "triage_audit": audit,
        "chain_opportunities": chains,
    }
    if cvss_result is not None:
        output["cvss"] = cvss_result
    output = finalize_report_draft(output).content

    if json_mode:
        print(json.dumps(output, indent=2, sort_keys=True))
        return

    if cvss_result is not None:
        print(
            f"CVSS v3.1: {cvss_result['base_score']} ({cvss_result['severity']}) "
            f"{cvss_result['vector']}"
        )
    print(f"Run: {selected_run or '(none)'}")
    verdicts = audit["verdicts"]
    print(
        f"Findings audited: {audit['total']}  "
        f"(pass={verdicts['pass']}, needs_correlation={verdicts['needs_correlation']}, "
        f"downgrade_info={verdicts['downgrade_info']}, reject_noise={verdicts['reject_noise']}, "
        f"confirmed_flagged={audit['confirmed_flagged']})"
    )
    for item in audit["items"]:
        gates = ", ".join(item["failed_gates"]) or "none"
        print(
            terminal_safe(
                f"  - [{item['verdict']} score={item['score']}] "
                f"{item['title']} ({item['severity']}/{item['status']}) gates={gates}"
            )
        )
    print(f"Chain candidates: {len(chains)}")
    for chain in chains:
        print(
            terminal_safe(
                f"  - [{chain['priority']}] {chain['chain_id']} {chain['pattern']}: "
                + " + ".join(chain["primitives"])
            )
        )
