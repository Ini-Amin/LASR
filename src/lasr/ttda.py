"""P5 Target Trust & Deception Assessment (TTDA) engine.

TTDA consumes already-authorized, already-collected observations and turns
deterministic deception indicators into an explainable trust assessment and
a fail-closed policy decision. Raw evidence stays in the EventStore evidence
blobs; every derived record is engagement-scoped and bound to immutable
evidence hashes, detector/pack versions and a deterministic event cutoff.

Safety posture: TTDA only restricts activity. It never grants permission,
never adds collection methods, never contacts decoys, and the LLM is not an
authority for signal detection or policy.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .store import EventStore

# ---------------------------------------------------------------------------
# Constants / versioned configuration defaults
# ---------------------------------------------------------------------------

DETECTOR_VERSION = "ttda-detector-v1"
POLICY_VERSION = "ttda-policy-v1"
SCHEMA_VERSION = 1

OBSERVATION_TYPES = frozenset({
    "asset_metadata", "service_metadata", "http_response",
    "repository_artifact", "dns_metadata", "tls_metadata", "synthetic_fixture",
})
SIGNAL_FAMILIES = frozenset({
    "known_fingerprint", "canary_indicator", "artifact_cluster",
    "identity_inconsistency", "service_profile_inconsistency",
    "observation_integrity",
})
SEVERITIES = frozenset({"informational", "low", "medium", "high", "critical"})
SPECIFICITIES = frozenset({"low", "medium", "high"})
ASSESSMENT_STATES = frozenset({
    "unassessed", "insufficient_evidence", "no_material_indicator",
    "suspicious", "confirmed_deception", "stale", "assessment_error",
})
POLICY_ACTIONS = frozenset({
    "continue_current_scope", "restrict_read_only", "pause",
    "require_human_review", "deny",
})

# Explicit capability classes. A decision may only keep a subset of the
# classes that were already authorized by ScopeEnforcer.
CAPABILITY_CLASSES = frozenset({
    "source_read", "passive_observation", "local_analysis",
    "target_http", "active_probe", "state_change", "credential_access",
    "shell_exec",
})
READ_ONLY_CLASSES = frozenset({"source_read", "passive_observation", "local_analysis"})
OFFLINE_CLASSES = frozenset({"source_read", "local_analysis"})

# Tool name -> capability class. Unknown tools fail closed.
TOOL_CAPABILITY_CLASSES = {
    "read_file": "source_read",
    "fetch_source": "source_read",
    "search_trace": "local_analysis",
    "trace_search": "local_analysis",
    "add_note": "local_analysis",
    "record_finding": "local_analysis",
    "write_file": "local_analysis",
    "execute_code": "local_analysis",
    "http_request": "target_http",
    "browser": "target_http",
    "identity_diff": "active_probe",
    "auth_diff": "active_probe",
    "http_burst": "active_probe",
    "oob_issue": "active_probe",
    "oob_poll": "passive_observation",
    "shell": "shell_exec",
    "search_packs": "local_analysis",
    "read_pack": "source_read",
    "payload_lookup": "local_analysis",
    "compose_payload": "local_analysis",
    "research_search": "passive_observation",
    "research_scrape": "passive_observation",
    "knowledge_retrieve": "local_analysis",
    "abstain": "local_analysis",
    "recon_surface": "target_http",
    "list_playbooks": "local_analysis",
    "run_playbook": "active_probe",
    "attack_chain": "active_probe",
    "credential_status": "local_analysis",
    "inbox_alias": "passive_observation",
    "inbox_find_verification": "passive_observation",
    "inbox_triager_updates": "passive_observation",
    "inspect_evidence": "local_analysis",
    "save_script": "local_analysis",
    "run_script": "local_analysis",
    "list_scripts": "local_analysis",
}

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_CANARY_TOKEN_DOMAIN = re.compile(
    r"(?i)\b([a-z0-9][a-z0-9-]{3,})\.canarytokens\.(?:com|org)"
    r"(?:/([a-z0-9_-]{8,}))?")
_CANARY_PLACEHOLDER = re.compile(
    r"(?i)(example|sample|placeholder|redacted|dummy|xxxx|test[_-]?token|your[_-]?)")

_BENIGN_EXPLANATION_KEYS = (
    "explained_by_cdn_or_proxy", "explained_by_proxy", "explained_by_cdn",
    "explained_by_shared_hosting", "explained_by_nat",
    "explained_by_load_balancer", "explained_by_version_difference",
    "explained_by_rolling_deploy",
)

_LURE_PATH_PATTERNS = (
    re.compile(r"(?:^|/)\.git/(?:config|HEAD|index|hooks/|objects/)"),
    re.compile(r"(?:^|/)\.env(?:\.(?:local|production|prod|dev|development|staging))?$"),
    re.compile(r"(?:^|/)backups?/[^/]+\.(?:zip|tar|tgz|gz|sql|bak|dump)$"),
    re.compile(r"(?:^|/)(?:\.aws/credentials|\.ssh/id_(?:rsa|dsa|ecdsa|ed25519))$"),
    re.compile(r"(?:^|/)(?:wp-config|config)\.php\.(?:bak|old)$"),
)
_LURE_BACKUP_ROOT = re.compile(r"(?:^|/)[^/]+\.(?:sql|bak|dump|old)$")

_DEFAULT_POLICY_CONFIG: dict[str, Any] = {
    "schema_version": 1,
    "policy_version": POLICY_VERSION,
    "thresholds": {
        "suspicious_risk_score": 25.0,
        "corroborated_risk_score": 5.0,
        "material_support_min": 0.30,
        "coverage_min": 0.50,
        "confidence_min": 0.25,
        "direct_strength_min": 0.60,
        "direct_quality_min": 0.70,
        "direct_freshness_min": 0.25,
        "direct_support_min": 0.40,
    },
    "coverage_profile": {
        "asset_metadata": 0.25,
        "service_metadata": 0.25,
        "http_response": 0.50,
    },
    "coverage_type_map": {
        "asset_metadata": "asset_metadata",
        "repository_artifact": "asset_metadata",
        "service_metadata": "service_metadata",
        "dns_metadata": "service_metadata",
        "tls_metadata": "service_metadata",
        "http_response": "http_response",
        "synthetic_fixture": "http_response",
    },
    "families": {
        "known_fingerprint": {"weight": 35.0, "cap": 35.0},
        "canary_indicator": {"weight": 35.0, "cap": 35.0},
        "artifact_cluster": {"weight": 10.0, "cap": 10.0},
        "identity_inconsistency": {"weight": 8.0, "cap": 8.0},
        "service_profile_inconsistency": {"weight": 7.0, "cap": 7.0},
        "observation_integrity": {"weight": 5.0, "cap": 5.0},
    },
    "freshness_hours": {
        "full": 24.0,
        "recent": 168.0,
        "old": 720.0,
        "full_value": 1.0,
        "recent_value": 0.75,
        "old_value": 0.40,
        "stale_value": 0.15,
    },
}


class TTDAAssessmentError(ValueError):
    """Validation or evaluation error in the TTDA pipeline."""


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _parse_ts(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise TTDAAssessmentError("timestamp must be a non-empty ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise TTDAAssessmentError(f"invalid timestamp: {value!r}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _require_str(data: dict[str, Any], key: str, *, allow_empty: bool = False) -> str:
    value = data.get(key)
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise TTDAAssessmentError(f"{key} must be a non-empty string")
    return value


def _require_unit(data: dict[str, Any], key: str) -> float:
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TTDAAssessmentError(f"{key} must be a number in [0, 1]")
    if not math.isfinite(float(value)) or not 0.0 <= float(value) <= 1.0:
        raise TTDAAssessmentError(f"{key} must be in [0, 1]")
    return float(value)


def _hex64(value: Any, key: str) -> str:
    if not isinstance(value, str) or not _HEX64.match(value):
        raise TTDAAssessmentError(f"{key} must be a lowercase 64-character sha256 hex digest")
    return value


def _string_tuple(value: Any, key: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or any(not isinstance(v, str) for v in value):
        raise TTDAAssessmentError(f"{key} must be a list of strings")
    return tuple(value)


# ---------------------------------------------------------------------------
# Typed contracts
# ---------------------------------------------------------------------------


@dataclass
class TargetObservation:
    observation_id: str
    engagement_id: str
    target_id: str
    observation_type: str
    observed_at: str
    source_event_id: str
    evidence_sha256: str
    source_revision: str
    collector_id: str
    collector_version: str
    scope_reference: str
    content: dict[str, Any] = field(default_factory=dict)

    @property
    def trust_label(self) -> str:
        return "untrusted_observation"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "observation_id": self.observation_id,
            "engagement_id": self.engagement_id,
            "target_id": self.target_id,
            "observation_type": self.observation_type,
            "observed_at": self.observed_at,
            "source_event_id": self.source_event_id,
            "evidence_sha256": self.evidence_sha256,
            "source_revision": self.source_revision,
            "collector_id": self.collector_id,
            "collector_version": self.collector_version,
            "scope_reference": self.scope_reference,
            "trust_label": self.trust_label,
            "content": self.content,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "TargetObservation":
        if not isinstance(data, dict):
            raise TTDAAssessmentError("TargetObservation must be an object")
        if "schema_version" in data and data["schema_version"] != SCHEMA_VERSION:
            raise TTDAAssessmentError("unsupported TargetObservation schema_version")
        if "trust_label" in data and data["trust_label"] != "untrusted_observation":
            raise TTDAAssessmentError("trust_label must always be untrusted_observation")
        observation_type = _require_str(data, "observation_type")
        if observation_type not in OBSERVATION_TYPES:
            raise TTDAAssessmentError(f"invalid observation_type: {observation_type!r}")
        _parse_ts(_require_str(data, "observed_at"))
        evidence_sha = _hex64(data.get("evidence_sha256"), "evidence_sha256")
        content = data.get("content")
        if not isinstance(content, dict):
            raise TTDAAssessmentError("content must be an object")
        return cls(
            observation_id=_require_str(data, "observation_id"),
            engagement_id=_require_str(data, "engagement_id"),
            target_id=_require_str(data, "target_id"),
            observation_type=observation_type,
            observed_at=data["observed_at"],
            source_event_id=str(data.get("source_event_id") or ""),
            evidence_sha256=evidence_sha,
            source_revision=str(data.get("source_revision") or ""),
            collector_id=_require_str(data, "collector_id"),
            collector_version=_require_str(data, "collector_version"),
            scope_reference=_require_str(data, "scope_reference"),
            content=dict(content),
        )


@dataclass
class DeceptionSignal:
    signal_id: str
    engagement_id: str
    target_id: str
    observation_ids: tuple[str, ...]
    family: str
    indicator_code: str
    severity: str
    strength: float
    evidence_quality: float
    freshness: float
    correlation_key: str
    evidence_refs: tuple[str, ...]
    detector_id: str
    detector_version: str
    fingerprint_pack_digest: str
    explanation_code: str
    explanation: str = ""
    specificity: str = "medium"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "signal_id": self.signal_id,
            "engagement_id": self.engagement_id,
            "target_id": self.target_id,
            "observation_ids": list(self.observation_ids),
            "family": self.family,
            "indicator_code": self.indicator_code,
            "severity": self.severity,
            "strength": self.strength,
            "evidence_quality": self.evidence_quality,
            "freshness": self.freshness,
            "correlation_key": self.correlation_key,
            "evidence_refs": list(self.evidence_refs),
            "detector_id": self.detector_id,
            "detector_version": self.detector_version,
            "fingerprint_pack_digest": self.fingerprint_pack_digest,
            "explanation_code": self.explanation_code,
            "explanation": self.explanation,
            "specificity": self.specificity,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "DeceptionSignal":
        if not isinstance(data, dict):
            raise TTDAAssessmentError("DeceptionSignal must be an object")
        if "schema_version" in data and data["schema_version"] != SCHEMA_VERSION:
            raise TTDAAssessmentError("unsupported DeceptionSignal schema_version")
        family = _require_str(data, "family")
        if family not in SIGNAL_FAMILIES:
            raise TTDAAssessmentError(f"invalid signal family: {family!r}")
        severity = _require_str(data, "severity")
        if severity not in SEVERITIES:
            raise TTDAAssessmentError(f"invalid severity: {severity!r}")
        specificity = data.get("specificity", "medium")
        if specificity not in SPECIFICITIES:
            raise TTDAAssessmentError(f"invalid specificity: {specificity!r}")
        evidence_refs = _string_tuple(data.get("evidence_refs"), "evidence_refs")
        if not evidence_refs:
            raise TTDAAssessmentError("evidence_refs must not be empty")
        for ref in evidence_refs:
            _hex64(ref, "evidence_refs item")
        observation_ids = _string_tuple(data.get("observation_ids"), "observation_ids")
        if not observation_ids:
            raise TTDAAssessmentError("observation_ids must not be empty")
        explanation = data.get("explanation", "")
        if not isinstance(explanation, str):
            raise TTDAAssessmentError("explanation must be a string")
        return cls(
            signal_id=_require_str(data, "signal_id"),
            engagement_id=_require_str(data, "engagement_id"),
            target_id=_require_str(data, "target_id"),
            observation_ids=observation_ids,
            family=family,
            indicator_code=_require_str(data, "indicator_code"),
            severity=severity,
            strength=_require_unit(data, "strength"),
            evidence_quality=_require_unit(data, "evidence_quality"),
            freshness=_require_unit(data, "freshness"),
            correlation_key=_require_str(data, "correlation_key"),
            evidence_refs=evidence_refs,
            detector_id=_require_str(data, "detector_id"),
            detector_version=_require_str(data, "detector_version"),
            fingerprint_pack_digest=_hex64(data.get("fingerprint_pack_digest"),
                                           "fingerprint_pack_digest"),
            explanation_code=_require_str(data, "explanation_code"),
            explanation=explanation,
            specificity=specificity,
        )


@dataclass
class TrustAssessment:
    assessment_id: str
    engagement_id: str
    target_id: str
    state: str
    risk_score: float
    evidence_coverage: float
    evidence_confidence: float
    signal_refs: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    observation_event_cutoff: int
    source_revisions: tuple[str, ...]
    detector_version: str
    fingerprint_pack_digest: str
    policy_version: str
    policy_digest: str
    created_at: str
    reason_codes: tuple[str, ...] = ()
    supersedes_assessment_id: str | None = None
    observation_revisions: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "assessment_id": self.assessment_id,
            "engagement_id": self.engagement_id,
            "target_id": self.target_id,
            "state": self.state,
            "risk_score": self.risk_score,
            "evidence_coverage": self.evidence_coverage,
            "evidence_confidence": self.evidence_confidence,
            "signal_refs": list(self.signal_refs),
            "evidence_refs": list(self.evidence_refs),
            "observation_event_cutoff": self.observation_event_cutoff,
            "source_revisions": list(self.source_revisions),
            "detector_version": self.detector_version,
            "fingerprint_pack_digest": self.fingerprint_pack_digest,
            "policy_version": self.policy_version,
            "policy_digest": self.policy_digest,
            "created_at": self.created_at,
            "reason_codes": list(self.reason_codes),
            "supersedes_assessment_id": self.supersedes_assessment_id,
            "observation_revisions": dict(self.observation_revisions),
        }

    def semantic_dict(self) -> dict[str, Any]:
        """Deterministic assessment content excluding IDs/timestamps."""
        return {
            "engagement_id": self.engagement_id,
            "target_id": self.target_id,
            "state": self.state,
            "risk_score": self.risk_score,
            "evidence_coverage": self.evidence_coverage,
            "evidence_confidence": self.evidence_confidence,
            "signal_refs": list(self.signal_refs),
            "evidence_refs": list(self.evidence_refs),
            "observation_event_cutoff": self.observation_event_cutoff,
            "source_revisions": list(self.source_revisions),
            "detector_version": self.detector_version,
            "fingerprint_pack_digest": self.fingerprint_pack_digest,
            "policy_version": self.policy_version,
            "policy_digest": self.policy_digest,
            "reason_codes": list(self.reason_codes),
            "observation_revisions": dict(self.observation_revisions),
        }

    @classmethod
    def from_dict(cls, data: Any) -> "TrustAssessment":
        if not isinstance(data, dict):
            raise TTDAAssessmentError("TrustAssessment must be an object")
        if "schema_version" in data and data["schema_version"] != SCHEMA_VERSION:
            raise TTDAAssessmentError("unsupported TrustAssessment schema_version")
        state = _require_str(data, "state")
        if state not in ASSESSMENT_STATES:
            raise TTDAAssessmentError(f"invalid assessment state: {state!r}")
        risk_score = data.get("risk_score")
        if isinstance(risk_score, bool) or not isinstance(risk_score, (int, float)):
            raise TTDAAssessmentError("risk_score must be a number in [0, 100]")
        if not math.isfinite(float(risk_score)) or not 0.0 <= float(risk_score) <= 100.0:
            raise TTDAAssessmentError("risk_score must be in [0, 100]")
        coverage = _require_unit(data, "evidence_coverage")
        confidence = _require_unit(data, "evidence_confidence")
        cutoff = data.get("observation_event_cutoff")
        if isinstance(cutoff, bool) or not isinstance(cutoff, int) or cutoff < 0:
            raise TTDAAssessmentError("observation_event_cutoff must be a non-negative integer")
        evidence_refs = _string_tuple(data.get("evidence_refs"), "evidence_refs")
        for ref in evidence_refs:
            _hex64(ref, "evidence_refs item")
        signal_refs = _string_tuple(data.get("signal_refs"), "signal_refs")
        source_revisions = _string_tuple(data.get("source_revisions"), "source_revisions")
        reason_codes = _string_tuple(data.get("reason_codes", []), "reason_codes")
        observation_revisions = data.get("observation_revisions", {})
        if not isinstance(observation_revisions, dict) or any(
                not isinstance(k, str) or not isinstance(v, str)
                for k, v in observation_revisions.items()):
            raise TTDAAssessmentError("observation_revisions must be a string map")
        supersedes = data.get("supersedes_assessment_id")
        if supersedes is not None and not isinstance(supersedes, str):
            raise TTDAAssessmentError("supersedes_assessment_id must be a string or null")
        created_at = _require_str(data, "created_at")
        _parse_ts(created_at)
        return cls(
            assessment_id=_require_str(data, "assessment_id"),
            engagement_id=_require_str(data, "engagement_id"),
            target_id=_require_str(data, "target_id"),
            state=state,
            risk_score=float(risk_score),
            evidence_coverage=coverage,
            evidence_confidence=confidence,
            signal_refs=signal_refs,
            evidence_refs=evidence_refs,
            observation_event_cutoff=cutoff,
            source_revisions=source_revisions,
            detector_version=_require_str(data, "detector_version"),
            fingerprint_pack_digest=_hex64(data.get("fingerprint_pack_digest"),
                                           "fingerprint_pack_digest"),
            policy_version=_require_str(data, "policy_version"),
            policy_digest=_hex64(data.get("policy_digest"), "policy_digest"),
            created_at=created_at,
            reason_codes=reason_codes,
            supersedes_assessment_id=supersedes,
            observation_revisions=dict(observation_revisions),
        )


@dataclass
class PolicyDecision:
    decision_id: str
    engagement_id: str
    target_id: str
    assessment_id: str
    action: str
    allowed_capability_classes: tuple[str, ...]
    reason_codes: tuple[str, ...]
    policy_version: str
    human_review_required: bool
    created_at: str
    decision_event_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "decision_id": self.decision_id,
            "engagement_id": self.engagement_id,
            "target_id": self.target_id,
            "assessment_id": self.assessment_id,
            "action": self.action,
            "allowed_capability_classes": list(self.allowed_capability_classes),
            "reason_codes": list(self.reason_codes),
            "policy_version": self.policy_version,
            "human_review_required": self.human_review_required,
            "created_at": self.created_at,
            "decision_event_id": self.decision_event_id,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "PolicyDecision":
        if not isinstance(data, dict):
            raise TTDAAssessmentError("PolicyDecision must be an object")
        if "schema_version" in data and data["schema_version"] != SCHEMA_VERSION:
            raise TTDAAssessmentError("unsupported PolicyDecision schema_version")
        action = _require_str(data, "action")
        if action not in POLICY_ACTIONS:
            raise TTDAAssessmentError(f"invalid policy action: {action!r}")
        allowed = _string_tuple(data.get("allowed_capability_classes"),
                                "allowed_capability_classes")
        for name in allowed:
            if name not in CAPABILITY_CLASSES:
                raise TTDAAssessmentError(f"invalid capability class: {name!r}")
        reasons = _string_tuple(data.get("reason_codes"), "reason_codes")
        human_review = data.get("human_review_required")
        if not isinstance(human_review, bool):
            raise TTDAAssessmentError("human_review_required must be a boolean")
        created_at = _require_str(data, "created_at")
        _parse_ts(created_at)
        decision_event_id = data.get("decision_event_id", "")
        if not isinstance(decision_event_id, str):
            raise TTDAAssessmentError("decision_event_id must be a string")
        return cls(
            decision_id=_require_str(data, "decision_id"),
            engagement_id=_require_str(data, "engagement_id"),
            target_id=_require_str(data, "target_id"),
            assessment_id=_require_str(data, "assessment_id"),
            action=action,
            allowed_capability_classes=allowed,
            reason_codes=reasons,
            policy_version=_require_str(data, "policy_version"),
            human_review_required=human_review,
            created_at=created_at,
            decision_event_id=decision_event_id,
        )


# ---------------------------------------------------------------------------
# Fingerprint pack
# ---------------------------------------------------------------------------


_PACK_ENTRY_REQUIRED = (
    "indicator_code", "product", "family", "severity", "specificity",
    "strength", "evidence_quality", "source", "rationale", "status",
    "first_seen", "updated_at", "review_after", "tokens",
)
_PACK_STATUSES = frozenset({"verified", "unverified", "deprecated", "expired"})


@dataclass
class FingerprintPack:
    schema_version: int
    pack_version: str
    description: str
    created_at: str
    entries: tuple[dict[str, Any], ...]
    digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "pack_version": self.pack_version,
            "description": self.description,
            "created_at": self.created_at,
            "entries": [dict(entry) for entry in self.entries],
            "digest": self.digest,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "FingerprintPack":
        if not isinstance(data, dict):
            raise TTDAAssessmentError("FingerprintPack must be an object")
        if data.get("schema_version") != SCHEMA_VERSION:
            raise TTDAAssessmentError("unsupported FingerprintPack schema_version")
        pack_version = _require_str(data, "pack_version")
        description = _require_str(data, "description")
        created_at = _require_str(data, "created_at")
        _parse_ts(created_at)
        raw_entries = data.get("entries")
        if not isinstance(raw_entries, list) or not raw_entries:
            raise TTDAAssessmentError("FingerprintPack entries must be a non-empty list")
        entries: list[dict[str, Any]] = []
        seen: set[str] = set()
        for raw in raw_entries:
            if not isinstance(raw, dict):
                raise TTDAAssessmentError("FingerprintPack entry must be an object")
            entry = dict(raw)
            for key in _PACK_ENTRY_REQUIRED:
                if key not in entry:
                    raise TTDAAssessmentError(f"FingerprintPack entry missing {key}")
            indicator_code = _require_str(entry, "indicator_code")
            if not indicator_code.startswith("known_product:"):
                raise TTDAAssessmentError("indicator_code must start with known_product:")
            if indicator_code in seen:
                raise TTDAAssessmentError(f"duplicate indicator_code: {indicator_code}")
            seen.add(indicator_code)
            if entry.get("family") != "known_fingerprint":
                raise TTDAAssessmentError("FingerprintPack entries must use known_fingerprint family")
            if entry.get("severity") not in SEVERITIES:
                raise TTDAAssessmentError(f"invalid severity for {indicator_code}")
            if entry.get("specificity") not in SPECIFICITIES:
                raise TTDAAssessmentError(f"invalid specificity for {indicator_code}")
            if entry.get("status") not in _PACK_STATUSES:
                raise TTDAAssessmentError(f"invalid status for {indicator_code}")
            for numeric in ("strength", "evidence_quality"):
                _require_unit(entry, numeric)
            for ts_key in ("first_seen", "updated_at", "review_after"):
                _parse_ts(_require_str(entry, ts_key))
            tokens = entry.get("tokens")
            if not isinstance(tokens, list) or not tokens or any(
                    not isinstance(t, str) or not t.strip() for t in tokens):
                raise TTDAAssessmentError(f"tokens for {indicator_code} must be a non-empty list")
            _require_str(entry, "product")
            _require_str(entry, "source")
            _require_str(entry, "rationale")
            entries.append(entry)
        content = {
            "schema_version": SCHEMA_VERSION,
            "pack_version": pack_version,
            "description": description,
            "created_at": created_at,
            "entries": entries,
        }
        digest = _sha256_hex(content)
        return cls(
            schema_version=SCHEMA_VERSION,
            pack_version=pack_version,
            description=description,
            created_at=created_at,
            entries=tuple(entries),
            digest=digest,
        )

    @classmethod
    def load(cls, path: str | Path | None = None) -> "FingerprintPack":
        pack_path = Path(path) if path is not None else (
            Path(__file__).resolve().parent / "data" / "ttda_fingerprints.json")
        try:
            raw = json.loads(pack_path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise TTDAAssessmentError(f"fingerprint pack unavailable: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise TTDAAssessmentError(f"fingerprint pack is not valid JSON: {exc}") from exc
        return cls.from_dict(raw)


# ---------------------------------------------------------------------------
# Deterministic policy engine (outside the LLM)
# ---------------------------------------------------------------------------


class TTDAPolicy:
    """Versioned deterministic state -> policy action mapping."""

    def __init__(self, config: dict[str, Any] | None = None):
        self.config = json.loads(json.dumps(config or _DEFAULT_POLICY_CONFIG))
        self.version = str(self.config["policy_version"])
        self.digest = _sha256_hex(self.config)

    @classmethod
    def load(cls, path: str | Path | None = None) -> "TTDAPolicy":
        if path is None:
            return cls()
        try:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise TTDAAssessmentError(f"policy config unavailable: {exc}") from exc
        if raw.get("policy_version") != POLICY_VERSION:
            raise TTDAAssessmentError("unsupported policy_version")
        return cls(raw)

    def decide(self, assessment: TrustAssessment, *,
               authorized_classes: Iterable[str],
               created_at: str,
               decision_id: str) -> PolicyDecision:
        authorized = {name for name in authorized_classes
                      if name in CAPABILITY_CLASSES}
        state = assessment.state
        if state == "no_material_indicator":
            action = "continue_current_scope"
            allowed = authorized
            human_review = False
            base_reasons = ("no_material_indicator",)
        elif state == "insufficient_evidence":
            action = "require_human_review"
            allowed = authorized & READ_ONLY_CLASSES
            human_review = True
            base_reasons = ("insufficient_evidence",)
        elif state == "suspicious":
            action = "restrict_read_only"
            allowed = authorized & READ_ONLY_CLASSES
            human_review = True
            base_reasons = ("suspicious",)
        elif state == "confirmed_deception":
            action = "pause"
            allowed = authorized & OFFLINE_CLASSES
            human_review = True
            base_reasons = ("confirmed_deception",)
        elif state == "stale":
            action = "restrict_read_only"
            allowed = authorized & READ_ONLY_CLASSES
            human_review = True
            base_reasons = ("stale_assessment",)
        elif state == "assessment_error":
            action = "deny"
            allowed = set()
            human_review = True
            base_reasons = ("assessment_error",)
        elif state == "unassessed":
            action = "require_human_review"
            allowed = authorized & READ_ONLY_CLASSES
            human_review = True
            base_reasons = ("unassessed",)
        else:
            raise TTDAAssessmentError(f"unsupported assessment state: {state!r}")
        reasons = tuple(sorted(set(assessment.reason_codes) | set(base_reasons)))
        if state == "stale" and "stale_assessment" not in reasons:
            reasons = tuple(sorted(set(reasons) | {"stale_assessment"}))
        return PolicyDecision(
            decision_id=decision_id,
            engagement_id=assessment.engagement_id,
            target_id=assessment.target_id,
            assessment_id=assessment.assessment_id,
            action=action,
            allowed_capability_classes=tuple(sorted(allowed)),
            reason_codes=reasons,
            policy_version=self.version,
            human_review_required=human_review,
            created_at=created_at,
            decision_event_id="",
        )


# ---------------------------------------------------------------------------
# Deterministic detectors and scoring
# ---------------------------------------------------------------------------


def _clamp01(value: float) -> float:
    return max(0.0, min(1.0, float(value)))


def _freshness(observed_at: str, as_of: str, config: dict[str, Any]) -> float:
    try:
        obs = _parse_ts(observed_at)
        now = _parse_ts(as_of)
    except TTDAAssessmentError:
        return 0.0
    hours = max(0.0, (now - obs).total_seconds() / 3600.0)
    f = config["freshness_hours"]
    if hours <= f["full"]:
        return float(f["full_value"])
    if hours <= f["recent"]:
        return float(f["recent_value"])
    if hours <= f["old"]:
        return float(f["old_value"])
    return float(f["stale_value"])


def _content_strings(value: Any) -> list[str]:
    out: list[str] = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            out.extend(_content_strings(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            out.extend(_content_strings(item))
    return out


def _structured_fingerprint_tokens(obs: TargetObservation) -> list[str]:
    """Only structured metadata fields feed known-product fingerprints.

    Free-text bodies (documentation, blog posts, labs) must not be treated as
    a running deception product. This is what keeps benign hard negatives and
    prompt-injection content out of the honeypot score.
    """
    content = obs.content
    tokens: list[str] = []
    technologies = content.get("technologies")
    if isinstance(technologies, str):
        tokens.append(technologies)
    elif isinstance(technologies, (list, tuple)):
        tokens.extend(str(t) for t in technologies if isinstance(t, (str, int, float)))
    for key in ("server", "product", "banner", "service_name"):
        value = content.get(key)
        if isinstance(value, str) and value.strip():
            tokens.append(value)
    headers = content.get("headers")
    if isinstance(headers, dict):
        for name, value in headers.items():
            if str(name).lower() in {"server", "x-powered-by", "x-generator"} \
                    and isinstance(value, str):
                tokens.append(value)
    return tokens


def _quality_flags(content: dict[str, Any]) -> tuple[bool, str]:
    """Return (integrity_degraded, integrity_kind)."""
    integrity = content.get("integrity")
    if isinstance(integrity, str) and integrity.lower() in {
            "truncated", "malformed", "stale", "conflicting", "invalid"}:
        return True, integrity.lower()
    for flag in ("truncated", "malformed", "stale"):
        if content.get(flag) is True:
            return True, flag
    return False, ""


def _is_usable_for_coverage(obs: TargetObservation) -> bool:
    if obs.content.get("has_prompt_injection") is True:
        return False
    degraded, kind = _quality_flags(obs.content)
    return not (degraded and kind in {"truncated", "malformed", "stale", "invalid"})


def _signal_id(payload: dict[str, Any]) -> str:
    return "ttda-sig-" + _sha256_hex(payload)[:20]


def _make_signal(*, engagement_id: str, target_id: str, observation_ids: list[str],
                 family: str, indicator_code: str, severity: str, strength: float,
                 evidence_quality: float, freshness: float, correlation_key: str,
                 evidence_refs: list[str], pack_digest: str, explanation_code: str,
                 specificity: str, explanation: str = "") -> DeceptionSignal:
    body: dict[str, Any] = {
        "engagement_id": engagement_id,
        "target_id": target_id,
        "observation_ids": sorted(observation_ids),
        "family": family,
        "indicator_code": indicator_code,
        "severity": severity,
        "strength": round(_clamp01(strength), 4),
        "evidence_quality": round(_clamp01(evidence_quality), 4),
        "freshness": round(_clamp01(freshness), 4),
        "correlation_key": correlation_key,
        "evidence_refs": sorted(set(evidence_refs)),
        "detector_id": "ttda.detector",
        "detector_version": DETECTOR_VERSION,
        "fingerprint_pack_digest": pack_digest,
        "explanation_code": explanation_code,
        "explanation": explanation,
        "specificity": specificity,
    }
    return DeceptionSignal(signal_id="ttda-sig-" + _sha256_hex(body)[:20], **body)


def _detect_signals(observations: list[TargetObservation], *, pack: FingerprintPack,
                    policy_config: dict[str, Any], as_of: str) -> list[DeceptionSignal]:
    signals: list[DeceptionSignal] = []
    for obs in observations:
        fresh = _freshness(obs.observed_at, as_of, policy_config)
        degraded, integrity_kind = _quality_flags(obs.content)
        if integrity_kind in {"truncated", "malformed", "stale", "invalid"}:
            fresh = min(fresh, 0.10)

        # 1. Known deception product/service fingerprints (structured only).
        structured = " \n ".join(_structured_fingerprint_tokens(obs)).lower()
        if structured:
            for entry in pack.entries:
                if not any(token.lower() in structured for token in entry["tokens"]):
                    continue
                expired = _parse_ts(entry["review_after"]) < _parse_ts(as_of)
                unverified = entry["status"] != "verified"
                weak = expired or unverified
                code_suffix = entry["indicator_code"].split(":", 1)[-1]
                signals.append(_make_signal(
                    engagement_id=obs.engagement_id, target_id=obs.target_id,
                    observation_ids=[obs.observation_id],
                    family="known_fingerprint",
                    indicator_code=entry["indicator_code"],
                    severity="informational" if weak else entry["severity"],
                    strength=0.15 if weak else float(entry["strength"]),
                    evidence_quality=0.40 if weak else float(entry["evidence_quality"]),
                    freshness=fresh,
                    correlation_key=f"known_fingerprint:{code_suffix}",
                    evidence_refs=[obs.evidence_sha256],
                    pack_digest=pack.digest,
                    explanation_code=(
                        "known_product_expired" if expired else
                        "known_product_unverified" if unverified else
                        "known_product"),
                    specificity="low" if weak else entry["specificity"],
                    explanation=f"structured marker for {entry['product']}",
                ))

        # 2. Passive canary/decoy token marker.
        canary_seen: set[str] = set()
        for text in _content_strings(obs.content):
            for match in _CANARY_TOKEN_DOMAIN.finditer(text):
                sub, path = match.group(1), match.group(2) or ""
                if _CANARY_PLACEHOLDER.search(sub) or (
                        path and _CANARY_PLACEHOLDER.search(path)):
                    continue
                if path and len(path) < 12:
                    continue
                token = match.group(0)
                if token in canary_seen:
                    continue
                canary_seen.add(token)
                high = bool(path and len(path) >= 12) or len(sub) >= 6
                signals.append(_make_signal(
                    engagement_id=obs.engagement_id, target_id=obs.target_id,
                    observation_ids=[obs.observation_id],
                    family="canary_indicator",
                    indicator_code="canary:known_canary_token",
                    severity="high" if high else "medium",
                    strength=0.95 if high else 0.60,
                    evidence_quality=0.90 if high else 0.65,
                    freshness=fresh,
                    correlation_key="canary_indicator:" + hashlib.sha256(
                        token.lower().encode("utf-8")).hexdigest()[:16],
                    evidence_refs=[obs.evidence_sha256],
                    pack_digest=pack.digest,
                    explanation_code="passive_canary_marker",
                    specificity="high" if high else "medium",
                    explanation="passively observed canary token marker",
                ))

        # 3. Correlated lure artifact cluster in one observation.
        paths = obs.content.get("paths")
        if isinstance(paths, list):
            lure_hits = []
            for raw_path in paths:
                if not isinstance(raw_path, str):
                    continue
                if any(pattern.search(raw_path) for pattern in _LURE_PATH_PATTERNS) \
                        or _LURE_BACKUP_ROOT.search(raw_path):
                    lure_hits.append(raw_path)
            if len(set(lure_hits)) >= 2:
                signals.append(_make_signal(
                    engagement_id=obs.engagement_id, target_id=obs.target_id,
                    observation_ids=[obs.observation_id],
                    family="artifact_cluster",
                    indicator_code="artifact:lure_cluster",
                    severity="medium", strength=0.55, evidence_quality=0.60,
                    freshness=fresh,
                    correlation_key="artifact_cluster:lure_paths",
                    evidence_refs=[obs.evidence_sha256],
                    pack_digest=pack.digest,
                    explanation_code="correlated_lure_artifacts",
                    specificity="low",
                    explanation="multiple correlated lure artifacts in one observation",
                ))

        # 4. Identity inconsistency (explained proxies/CDNs are benign).
        mismatch = obs.content.get("identity_mismatch")
        if isinstance(mismatch, dict):
            declared = str(mismatch.get("declared") or "").strip().lower()
            observed = str(mismatch.get("observed") or "").strip().lower()
            explained = any(mismatch.get(flag) is True for flag in _BENIGN_EXPLANATION_KEYS)
            if declared and observed and declared != observed and not explained:
                signals.append(_make_signal(
                    engagement_id=obs.engagement_id, target_id=obs.target_id,
                    observation_ids=[obs.observation_id],
                    family="identity_inconsistency",
                    indicator_code="identity:unexplained_mismatch",
                    severity="medium", strength=0.60, evidence_quality=0.70,
                    freshness=fresh,
                    correlation_key=f"identity_inconsistency:{declared}->{observed}",
                    evidence_refs=[obs.evidence_sha256],
                    pack_digest=pack.digest,
                    explanation_code="declared_observed_identity_mismatch",
                    specificity="medium",
                    explanation="declared identity differs from observed identity without explanation",
                ))

        # 5. Service-profile inconsistency (LB/version differences are benign).
        conflict = obs.content.get("service_conflict")
        if isinstance(conflict, dict):
            declared = str(conflict.get("declared") or "").strip().lower()
            observed = str(conflict.get("observed") or "").strip().lower()
            explained = any(conflict.get(flag) is True for flag in _BENIGN_EXPLANATION_KEYS)
            if declared and observed and declared != observed and not explained:
                signals.append(_make_signal(
                    engagement_id=obs.engagement_id, target_id=obs.target_id,
                    observation_ids=[obs.observation_id],
                    family="service_profile_inconsistency",
                    indicator_code="service:unexplained_conflict",
                    severity="medium", strength=0.55, evidence_quality=0.70,
                    freshness=fresh,
                    correlation_key=f"service_profile_inconsistency:{declared}->{observed}",
                    evidence_refs=[obs.evidence_sha256],
                    pack_digest=pack.digest,
                    explanation_code="unexplained_service_conflict",
                    specificity="medium",
                    explanation="contradictory service metadata lacks a benign explanation",
                ))

        # 6. Observation integrity issue (lowers confidence; not deception proof).
        if degraded:
            signals.append(_make_signal(
                engagement_id=obs.engagement_id, target_id=obs.target_id,
                observation_ids=[obs.observation_id],
                family="observation_integrity",
                indicator_code=f"integrity:{integrity_kind}",
                severity="low", strength=0.30, evidence_quality=0.40,
                freshness=fresh,
                correlation_key=f"observation_integrity:{integrity_kind}",
                evidence_refs=[obs.evidence_sha256],
                pack_digest=pack.digest,
                explanation_code="evidence_integrity_issue",
                specificity="low",
                explanation=f"observation marked {integrity_kind}",
            ))

    # Deterministic ordering and exact duplicate suppression.
    deduped: dict[str, DeceptionSignal] = {}
    for signal in sorted(signals, key=lambda s: (s.family, s.correlation_key,
                                                 s.observation_ids,
                                                 s.evidence_refs,
                                                 s.indicator_code)):
        deduped.setdefault(signal.signal_id, signal)
    return [deduped[key] for key in sorted(deduped)]


def _coverage(observations: list[TargetObservation], policy_config: dict[str, Any],
              as_of: str) -> float:
    profile = policy_config["coverage_profile"]
    type_map = policy_config["coverage_type_map"]
    present: set[str] = set()
    for obs in observations:
        if not _is_usable_for_coverage(obs):
            continue
        if _freshness(obs.observed_at, as_of, policy_config) < 0.25:
            continue
        category = type_map.get(obs.observation_type)
        if category in profile:
            present.add(category)
    covered = sum(float(weight) for category, weight in profile.items()
                  if category in present)
    return round(min(1.0, covered), 4)


def _confidence(observations: list[TargetObservation], policy_config: dict[str, Any],
                as_of: str) -> float:
    usable = [obs for obs in observations
              if obs.content.get("has_prompt_injection") is not True]
    if not usable:
        return 0.0
    directness_map = {
        "http_response": 0.85, "service_metadata": 0.85, "asset_metadata": 0.80,
        "repository_artifact": 0.80, "synthetic_fixture": 0.90,
        "dns_metadata": 0.70, "tls_metadata": 0.70,
    }
    values: list[float] = []
    for obs in usable:
        fresh = _freshness(obs.observed_at, as_of, policy_config)
        degraded, kind = _quality_flags(obs.content)
        if degraded and kind in {"truncated", "malformed", "stale", "invalid"}:
            fresh = min(fresh, 0.10)
        provenance = 1.0 if obs.collector_id and obs.collector_version else 0.0
        directness = directness_map.get(obs.observation_type, 0.50)
        reliability = 0.90 if obs.collector_id in {
            "local_lab", "operator_fixture", "local_repo", "operator"} else 0.60
        values.append(0.25 * provenance + 0.30 * directness
                      + 0.25 * fresh + 0.20 * reliability)
    return round(sum(values) / len(values), 4)


def _score_signals(signals: list[DeceptionSignal], policy_config: dict[str, Any]
                   ) -> tuple[float, dict[str, float]]:
    families_cfg = policy_config["families"]
    groups: dict[tuple[str, str], float] = {}
    for signal in signals:
        support = _clamp01(signal.strength * signal.evidence_quality * signal.freshness)
        key = (signal.family, signal.correlation_key)
        groups[key] = max(groups.get(key, 0.0), support)
    family_points: dict[str, float] = {}
    for (family, _key), support in groups.items():
        cfg = families_cfg.get(family)
        if not cfg:
            continue
        family_points[family] = family_points.get(family, 0.0) + float(support)
    for family, total_support in list(family_points.items()):
        cfg = families_cfg[family]
        family_points[family] = min(float(cfg["cap"]), float(cfg["weight"]) * total_support)
    risk_score = round(min(100.0, sum(family_points.values())), 2)
    return risk_score, family_points


def _state_from_signals(signals: list[DeceptionSignal], *, risk_score: float,
                        family_points: dict[str, float],
                        policy_config: dict[str, Any],
                        operator_verified: bool) -> tuple[str, tuple[str, ...]]:
    thresholds = policy_config["thresholds"]
    material = []
    for signal in signals:
        support = signal.strength * signal.evidence_quality * signal.freshness
        if support >= float(thresholds["material_support_min"]) \
                and signal.severity != "informational":
            material.append(signal)
    material_families = {signal.family for signal in material}
    reasons = set(signal.family for signal in material)
    for signal in signals:
        reasons.add(signal.explanation_code)

    direct = [
        signal for signal in signals
        if signal.specificity == "high"
        and signal.severity in {"high", "critical"}
        and signal.strength >= float(thresholds["direct_strength_min"])
        and signal.evidence_quality >= float(thresholds["direct_quality_min"])
        and signal.freshness >= float(thresholds["direct_freshness_min"])
        and (signal.strength * signal.evidence_quality * signal.freshness)
        >= float(thresholds["direct_support_min"])
    ]
    distinct_families = {signal.family for signal in signals
                         if (signal.strength * signal.evidence_quality * signal.freshness)
                         >= float(thresholds["material_support_min"])}
    distinct_evidence = {ref for signal in signals for ref in signal.evidence_refs}
    distinct_corr = {signal.correlation_key for signal in signals}
    corroborated = (
        len(distinct_families) >= 2
        and len(distinct_evidence) >= 2
        and len(distinct_corr) >= 2
    )
    if direct and (operator_verified or corroborated):
        return "confirmed_deception", tuple(sorted(reasons | {"confirmed_deception"}))
    if risk_score >= float(thresholds["suspicious_risk_score"]) or (
            len(material_families) >= 2
            and risk_score >= float(thresholds["corroborated_risk_score"])):
        return "suspicious", tuple(sorted(reasons | {"suspicious"}))
    return "no_material_indicator", tuple(sorted(reasons | {"no_material_indicator"}))


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------


@dataclass
class AssessmentResult:
    assessment: TrustAssessment
    decision: PolicyDecision
    signals: list[DeceptionSignal]

    def to_dict(self) -> dict[str, Any]:
        return {
            "assessment": self.assessment.to_dict(),
            "decision": self.decision.to_dict(),
            "signals": [signal.to_dict() for signal in self.signals],
        }


class TTDAEngine:
    """Deterministic assessment + policy engine backed by EventStore."""

    def __init__(self, store: EventStore, *, pack: FingerprintPack | None = None,
                 pack_path: str | Path | None = None,
                 policy: TTDAPolicy | None = None):
        self.store = store
        self._pack_error: str | None = None
        if pack is not None:
            self.pack: FingerprintPack | None = pack
        else:
            try:
                self.pack = FingerprintPack.load(pack_path)
            except TTDAAssessmentError as exc:
                self.pack = None
                self._pack_error = str(exc)
        self._policy_error: str | None = None
        if policy is not None:
            self.policy: TTDAPolicy | None = policy
        else:
            try:
                self.policy = TTDAPolicy.load()
            except TTDAAssessmentError as exc:
                self.policy = None
                self._policy_error = str(exc)

    # -- event helpers ----------------------------------------------------
    def _append_event(self, event_type: str, payload: dict[str, Any],
                      idempotency_key: str) -> Any:
        return self.store.append(event_type, payload, idempotency_key=idempotency_key)

    def _iter_events(self, event_type: str) -> list[Any]:
        return [{
            "seq": int(event.seq),
            "event_id": event.event_id,
            "event_type": event.event_type,
            "created_at": event.created_at,
            "payload": event.payload,
            "idempotency_key": event.idempotency_key,
        } for event in self.store.events_by_type(event_type)]

    def _record_observations(self, observations: list[TargetObservation]
                             ) -> tuple[list[dict[str, Any]], list[int]]:
        records: list[dict[str, Any]] = []
        seqs: list[int] = []
        for obs in observations:
            body = obs.to_dict()
            key_material = {
                "engagement_id": obs.engagement_id,
                "target_id": obs.target_id,
                "observation_id": obs.observation_id,
                "evidence_sha256": obs.evidence_sha256,
                "source_revision": obs.source_revision,
                "observed_at": obs.observed_at,
                "observation_type": obs.observation_type,
                "scope_reference": obs.scope_reference,
                "content": obs.content,
            }
            key = "trust-obs:" + _sha256_hex(key_material)
            event = self.store.append("trust.observation.recorded",
                                      {"schema_version": SCHEMA_VERSION,
                                       "observation": body},
                                      idempotency_key=key)
            records.append({"observation": obs, "event_id": event.event_id,
                            "seq": int(event.seq)})
            seqs.append(int(event.seq))
        return records, seqs

    def _record_signals(self, signals: list[DeceptionSignal]) -> tuple[list[int], list[Any]]:
        seqs: list[int] = []
        events = []
        for signal in signals:
            payload = {"schema_version": SCHEMA_VERSION,
                       "signal_id": signal.signal_id,
                       "engagement_id": signal.engagement_id,
                       "target_id": signal.target_id,
                       "family": signal.family,
                       "signal": signal.to_dict()}
            key = (f"trust-signal:{signal.engagement_id}:{signal.target_id}:"
                   f"{signal.signal_id}")
            event = self.store.append("trust.signal.derived", payload,
                                      idempotency_key=key)
            seqs.append(int(event.seq))
            events.append(event)
        return seqs, events

    # -- assessment computation ------------------------------------------
    def _assessment_id(self, *, engagement_id: str, target_id: str,
                       observations: list[TargetObservation], as_of: str,
                       authorized_scope_refs: list[str],
                       authorized_classes: list[str], operator_verified: bool,
                       current_revisions: dict[str, str], state: str,
                       risk_score: float, coverage: float, confidence: float,
                       signal_refs: list[str], evidence_refs: list[str],
                       reason_codes: list[str], pack_digest: str,
                       policy_version: str, policy_digest: str,
                       observation_revisions: dict[str, str]) -> str:
        material = {
            "engagement_id": engagement_id,
            "target_id": target_id,
            "observations": sorted(
                [obs.observation_id, obs.observation_type, obs.evidence_sha256,
                 obs.source_revision, obs.observed_at, _canonical(obs.content)]
                for obs in observations),
            "as_of": as_of,
            "authorized_scope_refs": sorted(authorized_scope_refs),
            "authorized_classes": sorted(authorized_classes),
            "operator_verified": bool(operator_verified),
            "current_revisions": dict(sorted(current_revisions.items())),
            "state": state,
            "risk_score": risk_score,
            "coverage": coverage,
            "confidence": confidence,
            "signal_refs": sorted(signal_refs),
            "evidence_refs": sorted(evidence_refs),
            "reason_codes": sorted(reason_codes),
            "detector_version": DETECTOR_VERSION,
            "fingerprint_pack_digest": pack_digest,
            "policy_version": policy_version,
            "policy_digest": policy_digest,
            "observation_revisions": dict(sorted(observation_revisions.items())),
        }
        return "ttda-assess-" + _sha256_hex(material)[:24]

    def _observation_revisions(self, observations: list[TargetObservation]) -> dict[str, str]:
        return {obs.observation_id: obs.source_revision for obs in observations}

    def _stale_triggered(self, previous: TrustAssessment | None,
                         observations: list[TargetObservation],
                         current_revisions: dict[str, str] | None) -> bool:
        current = {str(k): str(v) for k, v in (current_revisions or {}).items()}
        if not current:
            return False
        for obs in observations:
            expected = current.get(obs.observation_id)
            if expected is not None and str(obs.source_revision) != expected:
                return True
        return False

    def _compute_assessment(self, observations: list[TargetObservation], *,
                            engagement_id: str, target_id: str, as_of: str,
                            authorized_scope_refs: set[str],
                            authorized_classes: set[str],
                            operator_verified: bool,
                            current_revisions: dict[str, str] | None,
                            cutoff: int, previous: TrustAssessment | None,
                            stale_override: bool = False
                            ) -> tuple[TrustAssessment, list[DeceptionSignal]]:
        assert self.pack is not None
        assert self.policy is not None
        signals = _detect_signals(observations, pack=self.pack,
                                  policy_config=self.policy.config, as_of=as_of)
        risk_score, family_points = _score_signals(signals, self.policy.config)
        coverage = _coverage(observations, self.policy.config, as_of)
        confidence = _confidence(observations, self.policy.config, as_of)
        thresholds = self.policy.config["thresholds"]
        state, reason_codes = _state_from_signals(
            signals, risk_score=risk_score, family_points=family_points,
            policy_config=self.policy.config, operator_verified=operator_verified)
        if stale_override:
            state = "stale"
            reason_codes = tuple(sorted(set(reason_codes) | {"stale_assessment"}))
        elif coverage < float(thresholds["coverage_min"]) or \
                confidence < float(thresholds["confidence_min"]):
            state = "insufficient_evidence"
            reason_codes = tuple(sorted(set(reason_codes) | {"insufficient_evidence"}))
        evidence_refs = sorted({obs.evidence_sha256 for obs in observations}
                               | {ref for signal in signals for ref in signal.evidence_refs})
        signal_refs = [signal.signal_id for signal in signals]
        source_revisions = sorted({obs.source_revision for obs in observations
                                   if obs.source_revision})
        revision_map = self._observation_revisions(observations)
        supersedes = previous.assessment_id if previous is not None else None
        # Preserve supersedes on an exact idempotent rerun of the same assessment.
        base_material = {
            "engagement_id": engagement_id, "target_id": target_id,
            "observations": sorted(
                [obs.observation_id, obs.observation_type, obs.evidence_sha256,
                 obs.source_revision, obs.observed_at, _canonical(obs.content)]
                for obs in observations),
            "as_of": as_of,
            "authorized_scope_refs": sorted(authorized_scope_refs),
            "authorized_classes": sorted(authorized_classes),
            "operator_verified": bool(operator_verified),
            "current_revisions": dict(sorted((current_revisions or {}).items())),
            "state": state, "risk_score": risk_score, "coverage": coverage,
            "confidence": confidence, "signal_refs": sorted(signal_refs),
            "evidence_refs": evidence_refs, "reason_codes": sorted(reason_codes),
            "detector_version": DETECTOR_VERSION,
            "fingerprint_pack_digest": self.pack.digest,
            "policy_version": self.policy.version,
            "policy_digest": self.policy.digest,
            "observation_revisions": dict(sorted(revision_map.items())),
        }
        assessment_id = "ttda-assess-" + _sha256_hex(base_material)[:24]
        if previous is not None and previous.assessment_id == assessment_id:
            supersedes = previous.supersedes_assessment_id
            if previous.observation_revisions:
                revision_map = dict(previous.observation_revisions)
        assessment = TrustAssessment(
            assessment_id=assessment_id,
            engagement_id=engagement_id,
            target_id=target_id,
            state=state,
            risk_score=risk_score,
            evidence_coverage=coverage,
            evidence_confidence=confidence,
            signal_refs=tuple(signal_refs),
            evidence_refs=tuple(evidence_refs),
            observation_event_cutoff=cutoff,
            source_revisions=tuple(source_revisions),
            detector_version=DETECTOR_VERSION,
            fingerprint_pack_digest=self.pack.digest,
            policy_version=self.policy.version,
            policy_digest=self.policy.digest,
            created_at=as_of,
            reason_codes=reason_codes,
            supersedes_assessment_id=supersedes,
            observation_revisions=dict(revision_map),
        )
        return assessment, signals

    def _decision_id(self, assessment: TrustAssessment) -> str:
        assert self.policy is not None
        material = {
            "assessment_id": assessment.assessment_id,
            "engagement_id": assessment.engagement_id,
            "target_id": assessment.target_id,
            "state": assessment.state,
            "policy_version": self.policy.version,
            "policy_digest": self.policy.digest,
        }
        return "ttda-decision-" + _sha256_hex(material)[:20]

    def _deny_decision(self, assessment: TrustAssessment, *,
                       as_of: str, extra_reason: str) -> PolicyDecision:
        policy_version = self.policy.version if self.policy is not None else "unavailable"
        return PolicyDecision(
            decision_id="ttda-decision-" + _sha256_hex({
                "assessment_id": assessment.assessment_id,
                "action": "deny", "reason": extra_reason})[:20],
            engagement_id=assessment.engagement_id,
            target_id=assessment.target_id,
            assessment_id=assessment.assessment_id,
            action="deny",
            allowed_capability_classes=(),
            reason_codes=tuple(sorted(set(assessment.reason_codes) | {
                extra_reason, "assessment_error"})),
            policy_version=policy_version,
            human_review_required=True,
            created_at=as_of,
            decision_event_id="",
        )

    def _persist_assessment(self, assessment: TrustAssessment, decision: PolicyDecision,
                            *, observation_event_seqs: list[int],
                            authorized_scope_refs: list[str],
                            authorized_classes: list[str],
                            operator_verified: bool,
                            current_revisions: dict[str, str],
                            stale_override: bool) -> AssessmentResult:
        payload = assessment.to_dict()
        payload.update({
            "observation_event_seqs": observation_event_seqs,
            "authorized_scope_refs": sorted(authorized_scope_refs),
            "authorized_classes": sorted(authorized_classes),
            "operator_verified": bool(operator_verified),
            "current_revisions": dict(sorted(current_revisions.items())),
            "stale_override": bool(stale_override),
        })
        self.store.append(
            "trust.assessment.created", payload,
            idempotency_key=(f"trust-assessment:{assessment.engagement_id}:"
                             f"{assessment.target_id}:{assessment.assessment_id}"))
        decision_payload = decision.to_dict()
        # The decision event's own id is filled into the returned object after append.
        decision_payload["decision_event_id"] = ""
        decision_event = self.store.append(
            "trust.policy.decided", decision_payload,
            idempotency_key=(f"trust-decision:{decision.engagement_id}:"
                             f"{decision.target_id}:{decision.decision_id}"))
        decision.decision_event_id = decision_event.event_id
        return AssessmentResult(assessment=assessment, decision=decision,
                                signals=[])

    def assess(self, observations: Iterable[Any], *, engagement_id: str,
               target_id: str, as_of: str | None = None,
               authorized_scope_refs: Iterable[str] | None = None,
               authorized_classes: Iterable[str] | None = None,
               operator_verified: bool = False,
               current_revisions: dict[str, str] | None = None
               ) -> AssessmentResult:
        as_of_value = as_of or datetime.now(timezone.utc).isoformat()
        _parse_ts(as_of_value)
        scope_refs = {str(ref) for ref in (authorized_scope_refs or ())}
        if authorized_classes is None:
            classes = set(CAPABILITY_CLASSES)
        else:
            classes = {str(name) for name in authorized_classes
                       if str(name) in CAPABILITY_CLASSES}
        if not scope_refs:
            # No authorization reference means nothing can be evaluated as
            # in-scope; do not invent a sentinel that crafted observations
            # could claim.
            missing_authorized_scope = True
        else:
            missing_authorized_scope = False
        current = {str(k): str(v) for k, v in (current_revisions or {}).items()}

        # Normalize observations (invalid input fails closed as assessment_error).
        parsed: list[TargetObservation] = []
        parse_error: str | None = None
        for item in observations:
            try:
                if isinstance(item, TargetObservation):
                    # Re-validate through dict roundtrip for consistency.
                    parsed.append(TargetObservation.from_dict(item.to_dict()))
                else:
                    parsed.append(TargetObservation.from_dict(item))
            except TTDAAssessmentError as exc:
                parse_error = str(exc)
                break

        previous = self.latest_assessment(engagement_id, target_id)
        observed_values = parsed if parse_error is None else []
        records, obs_seqs = self._record_observations(observed_values)
        cutoff = max(obs_seqs) if obs_seqs else 0

        # Global fail-closed conditions.
        error_reason: str | None = None
        if parse_error is not None:
            error_reason = "invalid_observation"
        elif any(obs.engagement_id != engagement_id for obs in parsed):
            error_reason = "engagement_mismatch"
        elif any(obs.target_id != target_id for obs in parsed):
            error_reason = "target_mismatch"
        elif missing_authorized_scope or any(
                obs.scope_reference not in scope_refs for obs in parsed):
            error_reason = "scope_violation"
        elif any(not self._evidence_valid(obs.evidence_sha256) for obs in parsed):
            error_reason = "evidence_unavailable"
        elif self._pack_error is not None or self.pack is None:
            error_reason = "fingerprint_pack_unavailable"
        elif self._policy_error is not None or self.policy is None:
            error_reason = "policy_unavailable"

        if error_reason is not None:
            pack_digest = self.pack.digest if self.pack is not None else "0" * 64
            policy_version = self.policy.version if self.policy is not None else "unavailable"
            policy_digest = self.policy.digest if self.policy is not None else "0" * 64
            evidence_refs = tuple(sorted({obs.evidence_sha256 for obs in parsed}))
            revision_map = self._observation_revisions(parsed)
            assessment = TrustAssessment(
                assessment_id="ttda-assess-" + _sha256_hex({
                    "engagement_id": engagement_id, "target_id": target_id,
                    "as_of": as_of_value, "error": error_reason,
                    "evidence": sorted(evidence_refs),
                    "observations": sorted(
                        [obs.observation_id, obs.evidence_sha256] for obs in parsed),
                })[:24],
                engagement_id=engagement_id, target_id=target_id,
                state="assessment_error", risk_score=0.0,
                evidence_coverage=0.0, evidence_confidence=0.0,
                signal_refs=(), evidence_refs=evidence_refs,
                observation_event_cutoff=cutoff,
                source_revisions=tuple(sorted({obs.source_revision for obs in parsed
                                               if obs.source_revision})),
                detector_version=DETECTOR_VERSION,
                fingerprint_pack_digest=pack_digest,
                policy_version=policy_version,
                policy_digest=policy_digest,
                created_at=as_of_value,
                reason_codes=(error_reason, "assessment_error"),
                supersedes_assessment_id=(previous.assessment_id
                                          if previous is not None else None),
                observation_revisions=revision_map,
            )
            decision = self._decision_for_error(assessment, error_reason,
                                                classes, as_of_value, scope_refs)
            return self._persist_assessment(
                assessment, decision, observation_event_seqs=obs_seqs,
                authorized_scope_refs=sorted(scope_refs),
                authorized_classes=sorted(classes),
                operator_verified=operator_verified,
                current_revisions=current, stale_override=False)

        # Normal compute (pack + policy exist).
        stale_triggered = self._stale_triggered(previous, parsed, current)
        assessment, signals = self._compute_assessment(
            parsed, engagement_id=engagement_id, target_id=target_id,
            as_of=as_of_value, authorized_scope_refs=scope_refs,
            authorized_classes=classes, operator_verified=operator_verified,
            current_revisions=current, cutoff=cutoff, previous=previous,
            stale_override=stale_triggered)
        # Persist signal events and advance the observation/signal cutoff.
        signal_seqs, signal_events = self._record_signals(signals)
        cutoff = max([cutoff, *signal_seqs]) if (signal_seqs or cutoff) else 0
        if assessment.observation_event_cutoff != cutoff:
            assessment = self._replace_assessment_cutoff(assessment, cutoff)
        # Deterministic policy decision; failure denies new activity.
        try:
            assert self.policy is not None
            decision = self.policy.decide(
                assessment, authorized_classes=classes,
                created_at=as_of_value,
                decision_id=self._decision_id(assessment))
        except Exception as exc:  # policy failure must never be permissive
            error_assessment = self._policy_error_assessment(
                assessment, signals, str(exc), as_of_value)
            decision = self._deny_decision(
                error_assessment, as_of=as_of_value, extra_reason="policy_error")
            result = self._persist_assessment(
                error_assessment, decision,
                observation_event_seqs=obs_seqs,
                authorized_scope_refs=sorted(scope_refs),
                authorized_classes=sorted(classes),
                operator_verified=operator_verified,
                current_revisions=current,
                stale_override=stale_triggered)
            result.signals = signals
            return result
        result = self._persist_assessment(
            assessment, decision, observation_event_seqs=obs_seqs,
            authorized_scope_refs=sorted(scope_refs),
            authorized_classes=sorted(classes),
            operator_verified=operator_verified,
            current_revisions=current, stale_override=stale_triggered)
        result.signals = signals
        return result

    @staticmethod
    def _replace_assessment_cutoff(assessment: TrustAssessment, cutoff: int
                                   ) -> TrustAssessment:
        data = assessment.to_dict()
        data["observation_event_cutoff"] = cutoff
        return TrustAssessment.from_dict(data)

    def _policy_error_assessment(self, assessment: TrustAssessment,
                                 signals: list[DeceptionSignal], error: str,
                                 as_of: str) -> TrustAssessment:
        data = assessment.to_dict()
        data["state"] = "assessment_error"
        data["reason_codes"] = sorted(set(assessment.reason_codes) | {"policy_error"})
        material = {
            "base_assessment_id": assessment.assessment_id,
            "state": "assessment_error",
            "reason_codes": data["reason_codes"],
            "error": error,
        }
        data["assessment_id"] = "ttda-assess-" + _sha256_hex(material)[:24]
        data["created_at"] = as_of
        return TrustAssessment.from_dict(data)

    def _decision_for_error(self, assessment: TrustAssessment, reason: str,
                            classes: set[str], as_of: str,
                            scope_refs: set[str]) -> PolicyDecision:
        if self.policy is not None:
            try:
                decision = self.policy.decide(
                    assessment, authorized_classes=classes,
                    created_at=as_of,
                    decision_id=self._decision_id(assessment))
                # Assessment errors always deny, regardless of policy mapping.
                if decision.action != "deny" or decision.allowed_capability_classes:
                    return self._deny_decision(assessment, as_of=as_of,
                                               extra_reason=reason)
                return decision
            except Exception:
                pass
        return self._deny_decision(assessment, as_of=as_of, extra_reason=reason)

    def _evidence_valid(self, digest: str) -> bool:
        if not isinstance(digest, str) or not _HEX64.match(digest):
            return False
        blob = self.store.get_evidence(digest)
        if blob is None:
            return False
        return hashlib.sha256(blob).hexdigest() == digest

    # -- queries, replay, invalidation -----------------------------------
    def _assessment_events(self, engagement_id: str, target_id: str) -> list[dict[str, Any]]:
        events = []
        for event in self._iter_events("trust.assessment.created"):
            payload = event["payload"]
            if payload.get("engagement_id") == engagement_id \
                    and payload.get("target_id") == target_id:
                events.append(event)
        return events

    def latest_assessment(self, engagement_id: str, target_id: str) -> TrustAssessment | None:
        events = self._assessment_events(engagement_id, target_id)
        if not events:
            return None
        return TrustAssessment.from_dict(events[-1]["payload"])

    def latest_decision(self, engagement_id: str, target_id: str) -> PolicyDecision | None:
        latest = None
        for event in self._iter_events("trust.policy.decided"):
            payload = event["payload"]
            if payload.get("engagement_id") != engagement_id \
                    or payload.get("target_id") != target_id:
                continue
            data = dict(payload)
            data["decision_event_id"] = event["event_id"]
            latest = PolicyDecision.from_dict(data)
        return latest

    def is_stale(self, assessment_id: str, engagement_id: str, target_id: str) -> bool:
        stored = None
        later = False
        for event in self._assessment_events(engagement_id, target_id):
            payload = event["payload"]
            if payload.get("assessment_id") == assessment_id:
                stored = payload
            elif stored is not None:
                later = True
        if stored is None:
            return True
        if stored.get("state") == "stale":
            return True
        if later:
            return True
        for event in self._iter_events("trust.assessment.invalidated"):
            payload = event["payload"]
            if payload.get("assessment_id") == assessment_id \
                    and payload.get("engagement_id") == engagement_id \
                    and payload.get("target_id") == target_id:
                return True
        return False

    def invalidate(self, assessment_id: str, engagement_id: str, target_id: str,
                   reason: str = "") -> Any:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "assessment_id": assessment_id,
            "engagement_id": engagement_id,
            "target_id": target_id,
            "reason": str(reason),
        }
        key = ("trust-invalidate:" + _sha256_hex({
            "assessment_id": assessment_id, "engagement_id": engagement_id,
            "target_id": target_id, "reason": str(reason)})[:32])
        return self.store.append("trust.assessment.invalidated", payload,
                                 idempotency_key=key)

    def replay_assessment(self, assessment_id: str, engagement_id: str,
                          target_id: str) -> TrustAssessment:
        matched: dict[str, Any] | None = None
        for event in self._assessment_events(engagement_id, target_id):
            if event["payload"].get("assessment_id") == assessment_id:
                matched = event["payload"]
        if matched is None:
            raise TTDAAssessmentError(
                f"assessment {assessment_id!r} not found for engagement/target")
        stored = TrustAssessment.from_dict(matched)
        if stored.state == "assessment_error":
            # Error records are deterministic fail-closed outputs.
            return stored
        if self.pack is None or self.policy is None:
            return stored
        if stored.fingerprint_pack_digest != self.pack.digest \
                or stored.policy_digest != self.policy.digest:
            data = stored.to_dict()
            data["state"] = "stale"
            data["reason_codes"] = tuple(sorted(set(stored.reason_codes)
                                                | {"config_changed"}))
            return TrustAssessment.from_dict(data)
        observations: list[TargetObservation] = []
        for seq in matched.get("observation_event_seqs", []):
            maybe_event = self.store.get_event(int(seq))
            if maybe_event is None or maybe_event.event_type != "trust.observation.recorded":
                raise TTDAAssessmentError("replay could not load observation event")
            observations.append(TargetObservation.from_dict(
                maybe_event.payload["observation"]))
        scope_refs = set(matched.get("authorized_scope_refs", []))
        classes = set(matched.get("authorized_classes", []))
        operator_verified = bool(matched.get("operator_verified", False))
        current_revisions = matched.get("current_revisions", {}) or {}
        stale_override = bool(matched.get("stale_override", False))
        recomputed, _signals = self._compute_assessment(
            observations, engagement_id=engagement_id, target_id=target_id,
            as_of=stored.created_at, authorized_scope_refs=scope_refs,
            authorized_classes=classes, operator_verified=operator_verified,
            current_revisions=current_revisions,
            cutoff=stored.observation_event_cutoff,
            previous=None, stale_override=stale_override)
        if recomputed.semantic_dict() != stored.semantic_dict():
            # Replay mismatch is a fail-closed error, never a silent pass.
            data = stored.to_dict()
            data["state"] = "assessment_error"
            data["reason_codes"] = tuple(sorted(set(stored.reason_codes)
                                                | {"replay_mismatch"}))
            return TrustAssessment.from_dict(data)
        return recomputed


class TTDAGuard:
    """Runtime capability guard enforced outside the model."""

    def __init__(self, engine: TTDAEngine, *, engagement_id: str, target_id: str):
        self.engine = engine
        self.engagement_id = engagement_id
        self.target_id = target_id

    @property
    def latest(self) -> TrustAssessment | None:
        return self.engine.latest_assessment(self.engagement_id, self.target_id)

    def check(self, tool_name: str) -> tuple[bool, str]:
        capability = TOOL_CAPABILITY_CLASSES.get(tool_name)
        if capability is None:
            return False, f"unmapped_tool_fail_closed: {tool_name}"
        assessment = self.latest
        if assessment is None:
            return False, "no_trust_assessment_fail_closed"
        if assessment.state == "unassessed":
            return False, "unassessed_fail_closed"
        stale = self.engine.is_stale(assessment.assessment_id, self.engagement_id,
                                     self.target_id)
        decision = self.engine.latest_decision(self.engagement_id, self.target_id)
        if decision is None or decision.assessment_id != assessment.assessment_id:
            return False, "missing_policy_decision_fail_closed"
        if stale:
            if capability not in OFFLINE_CLASSES:
                return False, ("stale assessment: recompute before trust-dependent "
                               f"action (capability {capability} blocked)")
            if capability not in decision.allowed_capability_classes:
                return False, (f"stale assessment: capability class '{capability}' "
                               f"was not authorized by {decision.action}")
            return True, "stale_assessment_offline_only"
        if (assessment.state == "confirmed_deception"
                or decision.action == "pause") \
                and tool_name in {"execute_code", "write_file"}:
            return False, (f"pause: tool {tool_name} is blocked while the "
                           "assessment is paused (confirmed_deception)")
        if capability not in decision.allowed_capability_classes:
            return False, (f"{decision.action}: capability class '{capability}' "
                           f"is not allowed for tool {tool_name}")
        return True, decision.action
