"""Default hunt-runtime integration for the TTDA policy guard.

The runtime collects passive observations from already-authorized HTTP tool
results and asks the deterministic TTDA engine for an assessment. Before the
first authoritative observation exists, scope authorization alone governs, and
the pre-observation check is recorded. Once an assessment exists, the strict
``TTDAGuard`` policy is enforced outside the model.
"""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from .store import EventStore
from .ttda import (CAPABILITY_CLASSES, TOOL_CAPABILITY_CLASSES, TTDAEngine,
                   TTDAGuard, TTDAPolicy)

COLLECTOR_ID = "lasr_runtime_http"
COLLECTOR_VERSION = "1"

# Tools the default runtime can invoke; TTDA can only remove classes here.
RUNTIME_CAPABILITIES = frozenset({
    "source_read", "passive_observation", "local_analysis",
    "target_http", "active_probe", "shell_exec",
}) & CAPABILITY_CLASSES

_SERVICE_HEADER_NAMES = {"server", "x-powered-by", "x-generator"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_digest(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class TrustRuntime:
    """Collect observations from runtime tool results and enforce TTDAGuard."""

    def __init__(self, store: EventStore, run_id: str,
                 allowed_hosts: tuple[str, ...] | list[str],
                 target: str | None = None, *,
                 enabled: bool = True, degrade: Any = None,
                 policy_path: Any = None, target_id: str | None = None):
        self.store = store
        self.run_id = run_id
        self.enabled = bool(enabled)
        self.degrade = degrade
        hosts = [str(host).strip().lower() for host in allowed_hosts if str(host).strip()]
        self.allowed_hosts = tuple(hosts)
        self.target_id = (str(target_id).strip() if target_id else
                          (str(target).strip() if target else
                           (f"http://{hosts[0]}" if hosts else "")))
        self.engagement_id = run_id
        self._lock = threading.RLock()
        self._observations: dict[str, dict[str, Any]] = {}
        self._error = ""
        self._pre_observation_checks = 0
        self._asset_recorded = False
        self._assessment_rounds = 0
        self.engine = None
        self.guard = None
        if self.enabled:
            try:
                policy = TTDAPolicy.load(policy_path) if policy_path else None
                self.engine = TTDAEngine(store, policy=policy)
                self.guard = TTDAGuard(self.engine,
                                       engagement_id=self.engagement_id,
                                       target_id=self.target_id)
            except Exception as exc:
                self._error = f"{type(exc).__name__}: {exc}"
                if self.degrade is not None:
                    try:
                        self.degrade.record("trust_runtime_init_failed",
                                            "degrade", self._error)
                    except Exception:
                        pass

    # -- guard surface -----------------------------------------------------
    @property
    def latest(self):
        return self.guard.latest if self.guard is not None else None

    def check(self, tool_name: str) -> tuple[bool, str]:
        if not self.enabled:
            return True, "ttda_disabled"
        if self._error:
            return False, f"trust_runtime_error_fail_closed: {self._error}"
        if self.guard is None:
            return False, "trust_runtime_unavailable_fail_closed"
        assessment = self.guard.latest
        if assessment is None:
            self._pre_observation_checks += 1
            return True, "pre_observation_scope_authorized"
        return self.guard.check(tool_name)

    # -- observation collection -------------------------------------------
    def _put_json_evidence(self, payload: Any, tool: str) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
        return self.store.put_evidence(raw, "application/json",
                                       run_id=self.run_id, tool=tool)

    def _ensure_asset_observation(self) -> None:
        if self._asset_recorded:
            return
        self._asset_recorded = True
        content = {"hosts": list(self.allowed_hosts), "target": self.target_id}
        digest = self._put_json_evidence(content, "trust_runtime")
        obs_id = "lasr-asset-" + _canonical_digest({
            "run_id": self.run_id, "hosts": list(self.allowed_hosts),
            "target": self.target_id})[:20]
        self._observations[obs_id] = {
            "observation_id": obs_id,
            "engagement_id": self.engagement_id,
            "target_id": self.target_id,
            "observation_type": "asset_metadata",
            "observed_at": _now(),
            "source_event_id": "",
            "evidence_sha256": digest,
            "source_revision": "runtime-v1",
            "collector_id": "operator",
            "collector_version": COLLECTOR_VERSION,
            "scope_reference": self.target_id,
            "content": content,
        }

    def _service_observation(self, headers: dict[str, Any]) -> dict[str, Any] | None:
        kept = {}
        technologies: list[str] = []
        for name, value in headers.items():
            lowered = str(name).lower()
            if lowered in _SERVICE_HEADER_NAMES:
                text = str(value).strip()
                if not text:
                    continue
                kept[lowered] = text
                technologies.append(text)
        if not kept:
            return None
        content = {"technologies": technologies, "headers": kept}
        digest = self._put_json_evidence(content, "http_request")
        obs_id = "lasr-service-" + _canonical_digest(content)[:20]
        return {
            "observation_id": obs_id,
            "engagement_id": self.engagement_id,
            "target_id": self.target_id,
            "observation_type": "service_metadata",
            "observed_at": _now(),
            "source_event_id": "",
            "evidence_sha256": digest,
            "source_revision": "runtime-v1",
            "collector_id": COLLECTOR_ID,
            "collector_version": COLLECTOR_VERSION,
            "scope_reference": self.target_id,
            "content": content,
        }

    def observe_result(self, tool_name: str, arguments: dict[str, Any],
                       result: dict[str, Any]) -> None:
        """Record observations from a completed HTTP tool call and reassess."""
        if not self.enabled or self.engine is None or self.guard is None:
            return
        if tool_name != "http_request" or not isinstance(result, dict):
            return
        if result.get("error") or not isinstance(result.get("status"), int):
            return
        url = str(result.get("url") or (arguments or {}).get("url") or "")
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host or host not in self.allowed_hosts:
            return
        with self._lock:
            try:
                self._ensure_asset_observation()
                headers = result.get("headers")
                if not isinstance(headers, dict):
                    headers = {}
                body = str(result.get("body") or "")
                content: dict[str, Any] = {
                    "status": result.get("status"),
                    "url": url,
                    "truncated": bool(result.get("truncated")),
                    "body_excerpt": body[:512],
                    "headers": {
                        str(k).lower(): str(v) for k, v in headers.items()
                        if str(k).lower() in _SERVICE_HEADER_NAMES
                    },
                }
                digest = str(result.get("evidence_sha256") or "")
                if not digest or self.store.get_evidence(digest) is None:
                    digest = self._put_json_evidence(content, "http_request")
                obs_id = "lasr-http-" + _canonical_digest({
                    "url": url, "status": result.get("status"),
                    "digest": digest, "truncated": content["truncated"]})[:20]
                self._observations[obs_id] = {
                    "observation_id": obs_id,
                    "engagement_id": self.engagement_id,
                    "target_id": self.target_id,
                    "observation_type": "http_response",
                    "observed_at": _now(),
                    "source_event_id": "",
                    "evidence_sha256": digest,
                    "source_revision": "runtime-v1",
                    "collector_id": COLLECTOR_ID,
                    "collector_version": COLLECTOR_VERSION,
                    "scope_reference": self.target_id,
                    "content": content,
                }
                service = self._service_observation(headers)
                if service is not None:
                    self._observations[service["observation_id"]] = service
                observations = list(self._observations.values())
                assessment_result = self.engine.assess(
                    observations,
                    engagement_id=self.engagement_id,
                    target_id=self.target_id,
                    as_of=_now(),
                    authorized_scope_refs=[self.target_id],
                    authorized_classes=sorted(RUNTIME_CAPABILITIES),
                    current_revisions={"runtime-v1": "runtime-v1"})
                self._assessment_rounds += 1
                self.store.append("trust.runtime.assessed", {
                    "run_id": self.run_id,
                    "engagement_id": self.engagement_id,
                    "target_id": self.target_id,
                    "round": self._assessment_rounds,
                    "observations": len(observations),
                    "assessment_id": assessment_result.assessment.assessment_id,
                    "state": assessment_result.assessment.state,
                    "action": assessment_result.decision.action,
                    "allowed_capability_classes": list(
                        assessment_result.decision.allowed_capability_classes),
                    "reason_codes": list(assessment_result.assessment.reason_codes),
                })
            except Exception as exc:
                self._error = f"{type(exc).__name__}: {exc}"
                if self.degrade is not None:
                    try:
                        self.degrade.record("trust_runtime_failed", "degrade",
                                            self._error)
                    except Exception:
                        pass

    # -- diagnostics -------------------------------------------------------
    def summary(self) -> dict[str, Any]:
        latest = self.latest
        decision = None
        if self.engine is not None:
            decision = self.engine.latest_decision(self.engagement_id,
                                                   self.target_id)
        return {
            "enabled": self.enabled,
            "engagement_id": self.engagement_id,
            "target_id": self.target_id,
            "observations": len(self._observations),
            "assessment_rounds": self._assessment_rounds,
            "pre_observation_checks": self._pre_observation_checks,
            "error": self._error,
            "assessment_state": latest.state if latest is not None else "unassessed",
            "action": decision.action if decision is not None else "",
            "allowed_capability_classes": (
                list(decision.allowed_capability_classes)
                if decision is not None else []),
            "mapped_tools": sorted(
                tool for tool in TOOL_CAPABILITY_CLASSES
                if tool in self._known_tools()),
        }

    @staticmethod
    def _known_tools() -> set[str]:
        return set(TOOL_CAPABILITY_CLASSES)
