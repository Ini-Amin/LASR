"""Interactive dashboard actions: team launch, model chat, browser evidence.

The module stays HTTP-free. ``dashboard.py`` translates requests into these
methods and maps ``ActionError`` to JSON error responses. Provider clients are
created through an injectable factory so tests stay hermetic.
"""
from __future__ import annotations

import os
import re
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from types import SimpleNamespace
from typing import Any

from . import provider_settings
from .dashboard_view import agent_catalog, search_sessions, session_title
from .llm import LLMError, OpenAICompatibleProvider
from .provider_settings import SettingsError
from .providers import (
    ProviderStore,
    ResolvedProvider,
    resolve_fallback_provider,
    resolve_hunt_providers,
    resolve_provider_for_role,
    resolve_reviewer_enabled,
    resolve_reviewer_provider,
    resolve_specialist_specs,
    resolve_worker_specs,
)
from .skills import SpecialistRegistry
from .store import EventStore
from .url_policy import AmbiguousURLError, parse_strict_url

DEFAULT_TIMEOUT = 120.0
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
SELECTABLE_DEFAULT = "generalist"
MAX_HISTORY = 20


class ActionError(Exception):
    """Request validation or provider failure with an HTTP status."""

    def __init__(self, message: str, status: int = 400,
                 **payload: Any):
        super().__init__(message)
        self.status = int(status)
        self.extra = payload


def _args() -> Any:
    """Empty argparse-like namespace so saved routing is used."""
    return SimpleNamespace()


def _timeout_from_env() -> float:
    raw = os.environ.get("LASR_LLM_TIMEOUT", "")
    try:
        value = float(raw) if raw.strip() else DEFAULT_TIMEOUT
    except ValueError:
        value = DEFAULT_TIMEOUT
    return value if value > 0 else DEFAULT_TIMEOUT


def default_provider_factory(role: str, spec: ResolvedProvider,
                             timeout: float) -> Any:
    """Create the provider for a resolved spec (OpenAI-compatible or local CLI)."""
    if getattr(spec, "protocol", "openai") == "local_cli" or str(
            getattr(spec, "base_url", "")).startswith("local://"):
        from .local_agents import LocalAgentProvider
        return LocalAgentProvider(
            agent=str(spec.base_url).split("://", 1)[-1],
            model=spec.model,
            timeout=timeout,
        )
    return OpenAICompatibleProvider(
        model=spec.model,
        base_url=spec.base_url,
        api_key=spec.api_key,
        timeout=timeout,
        reasoning_effort=spec.reasoning_effort or None,
        profile_name=spec.profile_name,
    )


def _int_value(payload: Mapping[str, Any], key: str, default: int,
               minimum: int, maximum: int) -> int:
    raw = payload.get(key, default)
    try:
        value = int(raw)
    except (TypeError, ValueError):
        value = default
    return max(minimum, min(maximum, value))


def _float_value(payload: Mapping[str, Any], key: str, default: float,
                 minimum: float, maximum: float) -> float:
    raw = payload.get(key, default)
    try:
        value = float(raw)
    except (TypeError, ValueError):
        value = default
    if value != value or value < minimum:
        value = default
    return max(minimum, min(maximum, value))


class DashboardActions:
    """Owns background hunts and runs model chat over the recorded ledger."""

    def __init__(self, db_path: Any, *, evidence_key: str | bytes | None = None,
                 control_dir: Any = None,
                 provider_factory: Callable[[str, Any, float], Any] | None = None,
                 timeout: float | None = None):
        self.db_path = db_path
        self.evidence_key = evidence_key
        self.control_dir = control_dir
        self.provider_factory = provider_factory or default_provider_factory
        self._timeout = timeout
        self._lock = threading.RLock()
        self._runs: dict[str, dict[str, Any]] = {}
        self._threads: dict[str, threading.Thread] = {}

    # -- shared helpers ---------------------------------------------------
    def _llm_timeout(self) -> float:
        return float(self._timeout) if self._timeout else _timeout_from_env()

    def chat_spec(self, provider_store: ProviderStore) -> ResolvedProvider:
        """Resolve the worker chat profile, honoring saved routing and env."""
        spec = resolve_provider_for_role("worker", _args(), store=provider_store)
        if not spec.model:
            raise ValueError("no model configured for chat")
        return spec

    def chat_available(self, provider_store: ProviderStore) -> bool:
        try:
            self.chat_spec(provider_store)
        except Exception:
            return False
        return True

    def _provider_status(self, provider_store: ProviderStore) -> dict[str, Any]:
        models: list[dict[str, Any]] = []
        errors: list[str] = []
        try:
            settings = provider_settings.redacted_settings(provider_store)
            validation = settings.get("validation") or {}
            for message in list(validation.get("errors") or []):
                if str(message) not in errors:
                    errors.append(str(message))
            for message in list(validation.get("missing_env") or []):
                if str(message) not in errors:
                    errors.append(str(message))
            models = [dict(row) for row in settings.get("models") or []
                      if isinstance(row, Mapping)]
        except (SettingsError, ValueError, OSError) as exc:
            errors.append(str(exc))
        resolved = True
        try:
            resolve_hunt_providers(_args(), store=provider_store)
        except Exception as exc:
            resolved = False
            message = str(exc)
            if message not in errors:
                errors.append(message)
        return {
            "provider_ready": bool(resolved and not errors),
            "provider_errors": errors,
            "models": models,
        }

    # -- team catalog -----------------------------------------------------
    def team_catalog(self, provider_store: ProviderStore) -> dict[str, Any]:
        status = self._provider_status(provider_store)
        agents = []
        for profile in agent_catalog().values():
            row = dict(profile)
            row["selectable"] = row.get("kind") == "specialist"
            agents.append(row)
        recent = self._recent_sessions()
        with self._lock:
            active = [rec for rec in self._runs.values()
                      if rec.get("status") == "running"]
            daemon = {
                "running": bool(active),
                "active_runs": len(active),
            }
        return {
            "provider_ready": status["provider_ready"],
            "provider_errors": status["provider_errors"],
            "models": status["models"],
            "agents": agents,
            "daemon": daemon,
            "recent": recent,
        }

    def _recent_sessions(self) -> list[dict[str, Any]]:
        store = EventStore(self.db_path, evidence_key=self.evidence_key)
        try:
            events = store.list_events(limit=1_000_000)
            page = search_sessions(events, query="", page=1, size=50)
        finally:
            store.close()
        rows: list[dict[str, Any]] = []
        by_id: dict[str, dict[str, Any]] = {}
        for session in page.get("sessions") or []:
            row: dict[str, Any] = {
                "run_id": str(session.get("id") or ""),
                "title": str(session.get("title") or ""),
                "status": str(session.get("status") or "recorded"),
                "events": int(session.get("events") or 0),
                "updated_at": str(session.get("updated_at") or ""),
                "last_seq": int(session.get("last_seq") or 0),
                "agents": [],
                "goal": "",
                "target": "",
            }
            rows.append(row)
            by_id[row["run_id"]] = row
        with self._lock:
            runs = [dict(rec) for rec in self._runs.values()]
        for rec in runs:
            run_id = rec["run_id"]
            run_row: dict[str, Any] | None = by_id.get(run_id)
            if run_row is None:
                run_row = {
                    "run_id": run_id,
                    "title": session_title(rec.get("goal"), run_id),
                    "status": rec.get("status") or "running",
                    "events": 0,
                    "updated_at": "",
                    "last_seq": 0,
                    "agents": list(rec.get("agents") or []),
                    "goal": str(rec.get("goal") or ""),
                    "target": str(rec.get("target") or ""),
                }
                rows.insert(0, run_row)
                by_id[run_id] = run_row
            run_row["status"] = rec.get("status") or run_row["status"]
            run_row["agents"] = list(rec.get("agents") or [])
            run_row["goal"] = str(rec.get("goal") or run_row["goal"])
            run_row["target"] = str(rec.get("target") or run_row["target"])
            run_row["error"] = str(rec.get("error") or "")
        rows.sort(key=lambda item: (
            item.get("status") == "running",
            int(item.get("last_seq") or 0),
            str(item.get("updated_at") or ""),
        ), reverse=True)
        return rows

    # -- hunt launch ------------------------------------------------------
    def launch_hunt(self, provider_store: ProviderStore,
                    payload: Mapping[str, Any]) -> dict[str, Any]:
        from .engine import HuntConfig
        from .team import TeamEngine

        goal = str(payload.get("goal") or "").strip()
        if not goal:
            raise ActionError("goal is required", 400)
        target = str(payload.get("target") or "").strip()
        if target:
            try:
                parse_strict_url(target)
            except AmbiguousURLError as exc:
                raise ActionError(f"invalid target URL: {exc}", 400) from exc
        registry = SpecialistRegistry()
        valid_specialists = set(registry.names())
        raw_agents = payload.get("agents")
        agents: list[str] = []
        if raw_agents is not None:
            if not isinstance(raw_agents, list):
                raise ActionError("agents must be a list of specialists", 400)
            for item in raw_agents:
                name = str(item or "").strip().lower()
                if not name:
                    continue
                if name not in valid_specialists:
                    raise ActionError(f"unknown specialist: {item}", 400)
                if name not in agents:
                    agents.append(name)
        if not agents:
            agents = [SELECTABLE_DEFAULT]
        workers = _int_value(payload, "workers", 2, 1, 8)
        max_rounds = _int_value(payload, "max_rounds", 3, 1, 20)
        max_tool_calls = _int_value(payload, "max_tool_calls", 200, 1, 5000)
        timeout_seconds = _float_value(
            payload, "timeout_seconds", 1800.0, 1.0, 86_400.0)

        args = _args()
        try:
            planner_spec, worker_spec = resolve_hunt_providers(
                args, store=provider_store)
            worker_specs = resolve_worker_specs(
                args, worker_spec, store=provider_store)
            specialist_specs = resolve_specialist_specs(
                args, store=provider_store)
            reviewer_enabled = resolve_reviewer_enabled(
                args, store=provider_store)
            reviewer_spec = (
                resolve_reviewer_provider(args, worker_spec,
                                          store=provider_store)
                if reviewer_enabled else None)
            if reviewer_spec is not None and not reviewer_spec.model:
                raise ValueError("no model configured for the reviewer")
            fallback_spec = resolve_fallback_provider(
                args, store=provider_store)
        except ValueError as exc:
            raise ActionError(str(exc), 503) from exc

        timeout = self._llm_timeout()
        try:
            planner = self.provider_factory("planner", planner_spec, timeout)
            worker = self.provider_factory("worker", worker_spec, timeout)
            worker_providers = [worker]
            profile_providers: dict[str, Any] = {
                worker_spec.profile_name: worker
            } if worker_spec.profile_name else {}
            for extra_spec in worker_specs[1:]:
                existing = (profile_providers.get(extra_spec.profile_name)
                            if extra_spec.profile_name else None)
                if existing is None:
                    existing = self.provider_factory(
                        "worker", extra_spec, timeout)
                    if extra_spec.profile_name:
                        profile_providers[extra_spec.profile_name] = existing
                worker_providers.append(existing)
            specialist_providers: dict[str, Any] = {}
            for expert_name, expert_spec in specialist_specs.items():
                provider = (profile_providers.get(expert_spec.profile_name)
                            if expert_spec.profile_name else None)
                if provider is None:
                    provider = self.provider_factory(
                        "worker", expert_spec, timeout)
                    if expert_spec.profile_name:
                        profile_providers[expert_spec.profile_name] = provider
                specialist_providers[expert_name] = provider
            reviewer_provider = None
            if reviewer_spec is not None:
                reviewer_provider = self.provider_factory(
                    "reviewer", reviewer_spec, timeout)
            fallback_provider = (
                self.provider_factory("fallback", fallback_spec, timeout)
                if fallback_spec is not None else None)
        except Exception as exc:
            raise ActionError(f"provider setup failed: {exc}", 502) from exc

        run_id = uuid.uuid4().hex[:12]
        workspace = self.db_path.parent / "lasr-runs" / run_id
        workspace.mkdir(parents=True, exist_ok=True)
        config = HuntConfig(
            goal=goal,
            target=target or None,
            workspace=workspace,
            control_dir=self.control_dir,
            mode="team",
            workers=workers,
            max_rounds=max_rounds,
            max_tool_calls=max_tool_calls,
            timeout_seconds=timeout_seconds,
            reviewer_enabled=bool(
                reviewer_provider is not None),
        )
        event_store = EventStore(self.db_path, evidence_key=self.evidence_key)
        try:
            engine = TeamEngine(
                planner, worker, event_store, config,
                reviewer_provider=reviewer_provider,
                fallback_provider=fallback_provider,
                worker_providers=worker_providers,
                specialist_providers=specialist_providers,
                run_id=run_id,
                allowed_specialists=agents,
            )
        except Exception as exc:
            try:
                event_store.close()
            except Exception:
                pass
            raise ActionError(f"could not start hunt: {exc}", 400) from exc

        record = {
            "run_id": run_id,
            "goal": goal,
            "target": target,
            "agents": list(agents),
            "status": "running",
            "started_at": time.time(),
            "finished_at": 0.0,
            "error": "",
        }
        with self._lock:
            self._runs[run_id] = record

        def _execute() -> None:
            status = "error"
            error = ""
            try:
                summary = engine.run()
                status = str(getattr(summary, "status", "") or "error")
                error = str(getattr(summary, "error", "") or "")
            except Exception as exc:  # last-resort guard
                status = "error"
                error = f"{type(exc).__name__}: {exc}"
                try:
                    event_store.append("hunt.summary", {
                        "run_id": run_id, "status": status, "error": error})
                except Exception:
                    pass
            finally:
                try:
                    event_store.close()
                except Exception:
                    pass
                with self._lock:
                    record["status"] = status or "error"
                    record["error"] = error
                    record["finished_at"] = time.time()

        thread = threading.Thread(target=_execute,
                                  name=f"lasr-hunt-{run_id}", daemon=True)
        with self._lock:
            self._threads[run_id] = thread
        thread.start()
        return {
            "started": True,
            "run_id": run_id,
            "status": "running",
            "agents": list(agents),
        }

    # -- model chat -------------------------------------------------------
    def chat(self, provider_store: ProviderStore,
             payload: Mapping[str, Any]) -> dict[str, Any]:
        question = str(payload.get("question") or "").strip()
        if not question:
            raise ActionError("question is required", 400)
        run_id = str(payload.get("run_id") or "").strip()
        store = EventStore(self.db_path, evidence_key=self.evidence_key)
        try:
            events = store.list_events(limit=1_000_000)
        finally:
            store.close()
        if run_id:
            scoped = [event for event in events
                      if (event.payload or {}).get("run_id") == run_id]
            if not scoped:
                raise ActionError("Unknown session", 404)
        else:
            for event in reversed(events):
                if event.event_type == "hunt.started" and (event.payload or {}).get("run_id"):
                    run_id = str(event.payload["run_id"])
                    break
            if not run_id:
                raise ActionError("Unknown session", 404)
            scoped = [event for event in events
                      if (event.payload or {}).get("run_id") == run_id]
        try:
            spec = self.chat_spec(provider_store)
        except Exception as exc:
            raise ActionError(str(exc), 503,
                              fallback="local_lookup") from exc

        catalog = agent_catalog()
        agent_id = str(payload.get("agent") or "reviewer").strip().lower()
        profile = catalog.get(agent_id) or {}
        name = str(profile.get("name") or agent_id)
        role_title = str(profile.get("title") or "agent")
        system = (
            f"You are {name} ({agent_id}), the LASR {role_title}. "
            "Answer the operator's question about this recorded session. "
            "Ground claims in the session record and say when evidence is "
            "missing.\n\n" + _session_context(scoped)
        )
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": system[:12000]}]
        history = payload.get("history")
        if isinstance(history, list):
            for item in history[-MAX_HISTORY:]:
                if not isinstance(item, Mapping):
                    continue
                role = str(item.get("role") or "").strip().lower()
                content = item.get("content")
                if role in {"user", "assistant"} and isinstance(content, str) \
                        and content.strip():
                    messages.append({"role": role,
                                     "content": content[:6000]})
        messages.append({"role": "user", "content": question[:6000]})

        try:
            provider = self.provider_factory(
                "chat", spec, self._llm_timeout())
            response = provider.chat(messages)
            answer = str(getattr(response, "content", "") or "").strip()
            if not answer:
                raise LLMError("provider returned an empty answer")
        except Exception as exc:
            raise ActionError(f"model chat failed: {exc}", 502,
                              fallback="local_lookup") from exc
        return {
            "mode": "model",
            "answer": answer,
            "model": spec.model,
            "agent": agent_id,
        }

    def close(self) -> None:
        with self._lock:
            threads = list(self._threads.values())
        for thread in threads:
            if thread.is_alive():
                thread.join(timeout=2.0)


def _session_context(events: list[Any]) -> str:
    started: dict[str, Any] = {}
    summary: dict[str, Any] = {}
    findings: list[dict[str, Any]] = []
    notes: list[str] = []
    for event in events:
        etype = event.event_type
        payload = event.payload or {}
        if etype == "hunt.started":
            started = payload
        elif etype == "hunt.summary":
            summary = payload
        elif etype == "hunt.finding":
            findings.append(payload)
        elif etype in {"hunt.note", "hunt.fact", "hunt.hint"}:
            text = str(payload.get("text") or "").strip()
            if text:
                notes.append(text)
    lines = [
        f"Session goal: {str(started.get('goal') or '(unknown)')[:1000]}",
        f"Target: {str(started.get('target') or '(unknown)')[:500]}",
        f"Session status: {str(summary.get('status') or 'recorded')}",
    ]
    final_message = str(summary.get("final_message") or "").strip()
    if final_message:
        lines.append(f"Summary: {final_message[:1500]}")
    if findings:
        lines.append("Findings:")
        for finding in findings[-20:]:
            title = str(finding.get("title") or "")[:300]
            severity = str(finding.get("severity") or "")
            status = str(finding.get("status") or "")
            description = str(finding.get("description") or "")[:400]
            lines.append(
                f"- [{severity}/{status}] {title}: {description}".rstrip())
    if notes:
        lines.append("Recorded notes:")
        for note in notes[-12:]:
            lines.append(f"- {note[:500]}")
    return "\n".join(lines)[:8000]
