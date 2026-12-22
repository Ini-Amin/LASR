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
import time
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any
from urllib.parse import urlsplit

from .store import EventStore
from .observability import detect_repository_revision
from .ttda import (CAPABILITY_CLASSES, TOOL_CAPABILITY_CLASSES, TTDAEngine,
                   TTDAGuard, TTDAPolicy)

COLLECTOR_ID = "lasr_runtime_http"
COLLECTOR_VERSION = "1"
MAX_BODY_EXCERPT = 4096
MAX_OBSERVATIONS = 64

# Tools the default runtime can invoke; TTDA can only remove classes here.
RUNTIME_CAPABILITIES = frozenset({
    "source_read", "passive_observation", "local_analysis",
    "target_http", "active_probe", "shell_exec",
}) & CAPABILITY_CLASSES

_SERVICE_HEADER_NAMES = {"server", "x-powered-by", "x-generator"}

# Pre-observation scope authorization only covers read/observe nodes.
# Tools that can execute code or write files fail closed until an
# authoritative trust assessment exists.
_PRE_OBSERVATION_BLOCKED_TOOLS = frozenset({
    "shell", "execute_code", "write_file", "save_script", "run_script",
})
_PRE_OBSERVATION_BLOCKED_CAPABILITIES = frozenset({"shell_exec"})


@lru_cache(maxsize=1)
def _default_source_revision() -> str:
    return detect_repository_revision() or "python-runtime"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_digest(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _observation_signature(observation: dict[str, Any]) -> tuple[Any, ...]:
    return (observation.get("evidence_sha256"),
            observation.get("source_revision"),
            observation.get("content"))


class TrustRuntime:
    """Collect observations from runtime tool results and enforce TTDAGuard."""

    def __init__(self, store: EventStore, run_id: str,
                 allowed_hosts: tuple[str, ...] | list[str],
                 target: str | None = None, *,
                 enabled: bool = True, degrade: Any = None,
                 policy_path: Any = None, target_id: str | None = None,
                 scope: Any = None, host_registry: Any = None,
                 source_revision: str | None = None,
                 assessment_interval: float = 0.0,
                 max_observations: int = MAX_OBSERVATIONS):
        self.store = store
        self.run_id = run_id
        self.enabled = bool(enabled)
        self.degrade = degrade
        self.scope = scope
        hosts = [str(host).strip().lower() for host in allowed_hosts if str(host).strip()]
        if self.scope is not None and getattr(self.scope, "allowed_hosts", None):
            hosts = [str(host).strip().lower() for host in self.scope.allowed_hosts]
        elif hosts:
            try:
                from .tools import HuntScope
                self.scope = HuntScope.build(scope=",".join(hosts))
            except Exception:
                self.scope = None
        self.host_registry = host_registry
        self.allowed_hosts = tuple(dict.fromkeys(host for host in hosts if host))
        self.source_revision = (str(source_revision).strip()
                                if source_revision else "") or _default_source_revision()
        self.assessment_interval = max(0.0, float(assessment_interval))
        self.max_observations = max(1, int(max_observations))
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
        self._last_assessment_at: float | None = None
        self._pending_assessment = False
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

    def _host_allowed(self, host: str) -> bool:
        if self.host_registry is not None:
            try:
                if self.host_registry.is_approved(host):
                    return True
            except Exception:
                pass
        if self.scope is not None and hasattr(self.scope, "allows"):
            try:
                if self.scope.allows(host):
                    return True
            except Exception:
                pass
        return host in self.allowed_hosts

    def check(self, tool_name: str) -> tuple[bool, str]:
        if not self.enabled:
            return True, "ttda_disabled"
        with self._lock:
            if self._pending_assessment and self.guard is not None:
                self._assess_if_due()
            if self._error:
                return False, f"trust_runtime_error_fail_closed: {self._error}"
            if self.guard is None:
                return False, "trust_runtime_unavailable_fail_closed"
            assessment = self.guard.latest
            if assessment is None:
                capability = TOOL_CAPABILITY_CLASSES.get(tool_name)
                if capability is None:
                    return False, f"unmapped_tool_fail_closed: {tool_name}"
                if (capability in _PRE_OBSERVATION_BLOCKED_CAPABILITIES
                        or tool_name in _PRE_OBSERVATION_BLOCKED_TOOLS):
                    return False, (
                        "pre_observation_mutation_denied: "
                        f"tool {tool_name} (capability {capability}) requires "
                        "an authoritative trust assessment")
                self._pre_observation_checks += 1
                return True, "pre_observation_scope_authorized"
            return self.guard.check(tool_name)

    def flush_assessment(self, *, force: bool = True) -> bool:
        """Run a deferred assessment so throttled observations become current."""
        with self._lock:
            if not self.enabled or self.engine is None or self.guard is None:
                return False
            if not force and not self._pending_assessment:
                return False
            self._run_assessment()
            self._last_assessment_at = time.monotonic()
            self._pending_assessment = False
            return True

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
            "source_revision": self.source_revision,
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
            "source_revision": self.source_revision,
            "collector_id": COLLECTOR_ID,
            "collector_version": COLLECTOR_VERSION,
            "scope_reference": self.target_id,
            "content": content,
        }

    def observe_result(self, tool_name: str, arguments: dict[str, Any],
                       result: dict[str, Any]) -> None:
        """Record observations from a completed HTTP/browser tool call and reassess."""
        if not self.enabled or self.engine is None or self.guard is None:
            return
        if not isinstance(result, dict):
            return
        if tool_name == "browser":
            action = str((arguments or {}).get("action") or "").lower()
            if action not in {"goto", "solve", "text", "eval"}:
                return
            url = str(result.get("url") or (arguments or {}).get("url") or "")
            if not url or result.get("error"):
                return
            synthesized = {
                "url": url,
                "status": result.get("status") if isinstance(result.get("status"), int) else 200,
                "headers": dict(result.get("headers") or {}) if isinstance(result.get("headers"), dict) else {},
                "body": str(result.get("text") or result.get("body") or result.get("title") or ""),
                "truncated": bool(result.get("truncated")),
                "evidence_sha256": str(result.get("evidence_sha256") or ""),
            }
            result = synthesized
        elif tool_name != "http_request":
            return
        if result.get("error") or not isinstance(result.get("status"), int):
            return
        url = str(result.get("url") or (arguments or {}).get("url") or "")
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host or not self._host_allowed(host):
            return
        with self._lock:
            try:
                changed = False
                if not self._asset_recorded:
                    self._ensure_asset_observation()
                    changed = True
                headers = result.get("headers")
                if not isinstance(headers, dict):
                    headers = {}
                normalized_headers = {str(k).lower(): str(v)
                                      for k, v in headers.items()}
                body = str(result.get("body") or "")
                content: dict[str, Any] = {
                    "status": result.get("status"),
                    "url": url,
                    "truncated": bool(result.get("truncated")),
                    "body_excerpt": body[:MAX_BODY_EXCERPT],
                    "headers": normalized_headers,
                }
                digest = str(result.get("evidence_sha256") or "")
                if not digest or self.store.get_evidence(digest) is None:
                    digest = self._put_json_evidence(content, "http_request")
                obs_id = "lasr-http-" + _canonical_digest({
                    "url": url, "status": result.get("status"),
                    "digest": digest, "truncated": content["truncated"]})[:20]
                observation = {
                    "observation_id": obs_id,
                    "engagement_id": self.engagement_id,
                    "target_id": self.target_id,
                    "observation_type": "http_response",
                    "observed_at": _now(),
                    "source_event_id": "",
                    "evidence_sha256": digest,
                    "source_revision": self.source_revision,
                    "collector_id": COLLECTOR_ID,
                    "collector_version": COLLECTOR_VERSION,
                    "scope_reference": self.target_id,
                    "content": content,
                }
                existing = self._observations.get(obs_id)
                if (existing is None
                        or _observation_signature(existing) != _observation_signature(observation)):
                    self._observations[obs_id] = observation
                    changed = True
                service = self._service_observation(normalized_headers)
                if service is not None:
                    sid = service["observation_id"]
                    prior = self._observations.get(sid)
                    if (prior is None
                            or _observation_signature(prior) != _observation_signature(service)):
                        self._observations[sid] = service
                        changed = True
                changed = self._trim_observations() or changed
                if changed:
                    self._assess_if_due()
            except Exception as exc:
                self._error = f"{type(exc).__name__}: {exc}"
                if self.degrade is not None:
                    try:
                        self.degrade.record("trust_runtime_failed", "degrade",
                                            self._error)
                    except Exception:
                        pass

    def _trim_observations(self) -> bool:
        removed = False
        if len(self._observations) <= self.max_observations:
            return False
        for key in list(self._observations):
            if len(self._observations) <= self.max_observations:
                break
            if self._observations[key].get("observation_type") == "asset_metadata":
                continue
            del self._observations[key]
            removed = True
        return removed

    def _assess_if_due(self) -> None:
        now = time.monotonic()
        has_assessment = self.guard is not None and self.guard.latest is not None
        if (self.assessment_interval > 0 and has_assessment
                and self._last_assessment_at is not None
                and (now - self._last_assessment_at) < self.assessment_interval):
            self._pending_assessment = True
            return
        self._run_assessment()
        self._last_assessment_at = now
        self._pending_assessment = False

    def _run_assessment(self) -> None:
        assert self.engine is not None
        observations = list(self._observations.values())
        current_revisions = {
            str(observation["observation_id"]): self.source_revision
            for observation in observations}
        assessment_result = self.engine.assess(
            observations,
            engagement_id=self.engagement_id,
            target_id=self.target_id,
            as_of=_now(),
            authorized_scope_refs=[self.target_id],
            authorized_classes=sorted(RUNTIME_CAPABILITIES),
            current_revisions=current_revisions)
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
            "source_revision": self.source_revision,
        })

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
            "source_revision": self.source_revision,
            "observations": len(self._observations),
            "assessment_rounds": self._assessment_rounds,
            "pending_assessment": self._pending_assessment,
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
