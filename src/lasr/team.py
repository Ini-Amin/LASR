"""Planner/worker team engine for LASR hunts (v2).

The planner decomposes the goal into intents and never touches target
tools; workers claim intents and execute with the full toolset. ``TeamEngine``
composes the planner, scheduler, and worker mixins; the legacy import surface
is re-exported here.
"""
from __future__ import annotations

import json
import math
import sqlite3
import threading
import traceback
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .blackboard import (Blackboard, IntentAdmission, LoopGuard,
                         StepBackAdvisor)
from .browser import BrowserTool
from .budget import BudgetExceeded, BudgetLedger
from .coverage import analyze_hunt, classify_text
from .defensive import build_defensive_pack
from .frontier import build_frontier
from .playbooks import derive_attack_chains
from .delivery import finalize_delivery
from .hunt_flow import resolve_runtime_broker_and_identities
from .hypotheses import HypothesisError, HypothesisLedger, portfolio_gaps
from .identities import IdentityJar
from .engine import (CODEMODE_GUIDANCE, HuntConfig, compact_messages,
                     manifest_warning_messages, prepare_run_manifest,
                     prompt_composition, safe_manifest_config,
                     tool_result_for_context)
from .knowledge import SourceIndex, knowledge_utilization
from .knowledge_evaluation import citation_metrics
from .model_evaluation import (abstention_summary, calibration_report,
                               intent_schema_errors)
from .observability import RunManifest, prompt_sha256
from .opplan import OPPlan
from .leases import MutationLeaseManager
from .pacing import HostPacer, resolve_guidelines
from .packs import default_prompt_block
from .policy import PolicyGate
from .roe import RoE
from .llm import LLMError, is_refusal_finish_reason
from .dashboard import ControlPlane, SteeringController
from .proxy import RecordingProxy
from .runtime_context import (compile_state_buckets, graph_context_block,
                              prepare_code_graph, state_graph_context_block)
from .runtime_security import NeverList, SandboxLimits
from .reliability import (CircuitBreaker, CircuitOpenError, DegradationLog,
                          DiskBudget, PriceTable, UsageTracker,
                          UsageTrackingProvider, provider_health,
                          settlement_messages, settlement_record,
                          wrap_provider)
from .skills import (SkillLibrary, SpecialistRegistry, filter_tool_schemas,
                     resolve_specialist)
from .store import EventStore
from .target_memory import load_target_memory, render_target_memory
from .trust_runtime import TrustRuntime
from .tokenizers import resolve_tokenizer, tokenizer_info
from .task_runtime import (BudgetLimits, CapabilityRegistry, CapabilitySpec,
                           DisposableWorkspace, ScopedBudget,
                           ScopedBudgetBook, ScopedBudgetExceeded,
                           TaskDAG, TaskNode, TaskStateTracker,
                           can_transition)
from .tools import HuntScope, ToolExecutor, _schema, parse_identify_header, worker_tool_schemas as _worker_schemas

from .team_planner import PLANNER_PROMPT, PLANNER_TOOLS, PlannerMixin
from .team_scheduler import (MAX_REQUEUES, Intent, SchedulerMixin,
                             TeamSummary, _BudgetStop, _RoleStats,
                             _SharedBudget, _bounded_json)
from .team_worker import WORKER_PROMPT, WorkerMixin

__all__ = [
    "MAX_REQUEUES",
    "Any",
    "Blackboard",
    "BrowserTool",
    "BudgetExceeded",
    "BudgetLedger",
    "BudgetLimits",
    "CODEMODE_GUIDANCE",
    "Callable",
    "CapabilityRegistry",
    "CapabilitySpec",
    "CircuitBreaker",
    "CircuitOpenError",
    "ControlPlane",
    "DegradationLog",
    "DiskBudget",
    "DisposableWorkspace",
    "EventStore",
    "HostPacer",
    "HuntConfig",
    "HuntScope",
    "HypothesisError",
    "HypothesisLedger",
    "IdentityJar",
    "Intent",
    "IntentAdmission",
    "LLMError",
    "LoopGuard",
    "MutationLeaseManager",
    "NeverList",
    "OPPlan",
    "PLANNER_PROMPT",
    "PLANNER_TOOLS",
    "Path",
    "PlannerMixin",
    "PolicyGate",
    "PriceTable",
    "RecordingProxy",
    "RoE",
    "RunManifest",
    "SandboxLimits",
    "SchedulerMixin",
    "ScopedBudget",
    "ScopedBudgetBook",
    "ScopedBudgetExceeded",
    "SkillLibrary",
    "SourceIndex",
    "SpecialistRegistry",
    "SteeringController",
    "StepBackAdvisor",
    "TaskDAG",
    "TaskNode",
    "TaskStateTracker",
    "TeamEngine",
    "TeamSummary",
    "ThreadPoolExecutor",
    "ToolExecutor",
    "TrustRuntime",
    "UsageTracker",
    "UsageTrackingProvider",
    "WORKER_PROMPT",
    "WorkerMixin",
    "_BudgetStop",
    "_RoleStats",
    "_SharedBudget",
    "_bounded_json",
    "_schema",
    "_worker_schemas",
    "abstention_summary",
    "analyze_hunt",
    "build_defensive_pack",
    "build_frontier",
    "calibration_report",
    "can_transition",
    "citation_metrics",
    "classify_text",
    "compact_messages",
    "compile_state_buckets",
    "dataclass",
    "default_prompt_block",
    "derive_attack_chains",
    "field",
    "filter_tool_schemas",
    "finalize_delivery",
    "graph_context_block",
    "intent_schema_errors",
    "is_refusal_finish_reason",
    "json",
    "knowledge_utilization",
    "load_target_memory",
    "manifest_warning_messages",
    "math",
    "parse_identify_header",
    "portfolio_gaps",
    "prepare_code_graph",
    "prepare_run_manifest",
    "prompt_composition",
    "prompt_sha256",
    "provider_health",
    "render_target_memory",
    "resolve_guidelines",
    "resolve_specialist",
    "resolve_tokenizer",
    "safe_manifest_config",
    "settlement_messages",
    "settlement_record",
    "sqlite3",
    "state_graph_context_block",
    "threading",
    "time",
    "tokenizer_info",
    "tool_result_for_context",
    "traceback",
    "uuid",
    "wrap_provider",
]


class TeamEngine(PlannerMixin, SchedulerMixin, WorkerMixin):
    def _approval_approver(self, judge_provider: Any) -> Any:
        from .llm_judge import resolve_approval_approver
        return resolve_approval_approver(
            self.config, self.control, judge_provider, self.store,
            getattr(self, "run_id", ""))

    def __init__(self, planner_provider: Any, worker_provider: Any,
                 store: EventStore, config: HuntConfig, *,
                 browser_backend: Any = None, browser_factory: Any = None,
                 tool_executor: Any = None,
                 worker_tool_schemas: list[dict[str, Any]] | None = None,
                 worker_prompt_template: str | None = None,
                 planner_prompt_template: str | None = None,
                 extra_planner_tools: list[dict[str, Any]] | None = None,
                 extra_planner_tool_handler: Any = None,
                 reviewer_provider: Any = None,
                 repair_provider: Any = None,
                 fallback_provider: Any = None,
                 worker_providers: list[Any] | None = None,
                 specialist_providers: dict[str, Any] | None = None,
                 run_id: str | None = None,
                 allowed_specialists: list[str] | None = None):
        # Injection points for benchmark adapters (e.g. Sec-ACE): a custom
        # tool executor + schemas replace the default http/browser/shell
        # toolset, prompt templates replace the hunt prompts, and extra
        # planner tools (e.g. submit_answer) route to the adapter handler.
        # Defaults preserve the standalone hunt behavior exactly.
        self.store = store
        self.config = config
        config.apply_model_context_cap(
            getattr(p, "model", "") for p in
            (planner_provider, worker_provider, reviewer_provider,
             repair_provider, fallback_provider,
             *(worker_providers or []),
             *(specialist_providers or {}).values())
            if p is not None)
        self.scope = HuntScope.build(config.target, config.scope)
        self.identify = parse_identify_header(config.identify)
        self._allowed_specialists = allowed_specialists
        self.run_id = str(run_id) if run_id else uuid.uuid4().hex[:12]
        self.resume_state: dict[str, Any] | None = None
        if config.resume_run_id:
            from .sessions import load_run_state
            self.resume_state = load_run_state(store, config.resume_run_id)
            self.run_id = self.resume_state["run_id"]
        workspace = (Path(config.workspace) if config.workspace
                     else (Path(self.resume_state["workspace"])
                           if self.resume_state and self.resume_state.get("workspace")
                           else Path("lasr-runs") / self.run_id))
        self.tokenizer = resolve_tokenizer(
            config.tokenizer, model=getattr(worker_provider, "model", ""))
        pool_sources = list(worker_providers) if worker_providers else [worker_provider]
        specialist_sources = list((specialist_providers or {}).values())
        for candidate in (planner_provider, worker_provider, reviewer_provider,
                          repair_provider, fallback_provider, *pool_sources,
                          *specialist_sources):
            if candidate is not None:
                try:
                    candidate.tokenizer = self.tokenizer
                except Exception:
                    pass
        self.ledger = BudgetLedger(store)
        self._ledger_lock = threading.Lock()
        self.prices = PriceTable.load(config.prices_file)
        self.usage = UsageTracker(self.ledger, self.run_id, self.prices,
                                  max_cost_usd=config.max_cost_usd, store=store,
                                  tokenizer=self.tokenizer)
        self.disk = DiskBudget(workspace, db_path=store.path,
                               max_workspace_bytes=config.max_workspace_bytes,
                               max_db_bytes=config.max_db_bytes,
                               max_spill_files=config.max_spill_files,
                               min_free_bytes=config.min_free_disk_bytes,
                               store=store)
        self.degrade = DegradationLog(store, self.run_id)
        self.control = ControlPlane(store.path, config.control_dir)
        self.steering = SteeringController(self.control, store, self.run_id)
        self._disk_pressure = False
        self._fallback_provider = fallback_provider
        self.planner = self._wrap_provider(planner_provider, "planner")
        raw_pool = list(worker_providers) if worker_providers else [worker_provider]
        if not raw_pool:
            raw_pool = [worker_provider]
        wrapped_by_identity: dict[int, Any] = {}
        self.worker_pool: list[Any] = []
        for raw_provider in raw_pool:
            wrapped = wrapped_by_identity.get(id(raw_provider))
            if wrapped is None:
                wrapped = self._wrap_provider(raw_provider, "worker")
                wrapped_by_identity[id(raw_provider)] = wrapped
            self.worker_pool.append(wrapped)
        self.worker = self.worker_pool[0]
        self.worker_models = [getattr(provider, "model", "")
                              for provider in self.worker_pool]
        self.specialist_providers: dict[str, Any] = {}
        for name, raw_provider in (specialist_providers or {}).items():
            if raw_provider is None:
                continue
            wrapped = wrapped_by_identity.get(id(raw_provider))
            if wrapped is None:
                wrapped = self._wrap_provider(raw_provider, "worker")
                wrapped_by_identity[id(raw_provider)] = wrapped
            clean_name = str(name).strip()
            self.specialist_providers[clean_name] = wrapped
            self.specialist_providers.setdefault(clean_name.lower(), wrapped)
        self.reviewer_provider = self._wrap_provider(reviewer_provider, "reviewer")
        self.repair_provider = self._wrap_provider(
            repair_provider if repair_provider is not None else reviewer_provider,
            "repair")
        from .bundles import resolve_policy_and_roe
        self.policy, self.roe = resolve_policy_and_roe(
            policy_bundle_path=getattr(config, "policy_bundle_path", None),
            policy_path=config.policy_path,
            roe_path=config.roe_path)
        self.opplan: OPPlan | None = None
        self._opplan_runtime: dict[str, Any] = {}
        opplan_path = getattr(config, "opplan_path", None)
        if opplan_path:
            try:
                opplan_raw = json.loads(
                    Path(opplan_path).read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ValueError(
                    f"cannot load OPPLAN {opplan_path}: {exc}") from exc
            self.opplan = OPPlan.from_dict(opplan_raw)
        self.alerts: list[str] = []
        self.guidelines = resolve_guidelines(config, self.policy)
        self.pacer = HostPacer(self.guidelines, store=store,
                               run_id=self.run_id,
                               notify=self._on_traffic_alert)
        (self.extra_headers, self.credential_broker, self.imap_client,
         self.identities, self._owns_broker) = resolve_runtime_broker_and_identities(
             config, workspace)
        self.browser = BrowserTool(store=store, run_id=self.run_id, workspace=workspace,
                                   scope=self.scope, identify=self.identify,
                                   extra_headers=self.extra_headers,
                                   backend=browser_backend, backend_factory=browser_factory,
                                   max_tabs=config.max_browser_tabs,
                                   canary_config=(self.policy.canary
                                                  if self.policy else None))
        self.never_list = (NeverList.load(config.never_list_path)
                           if config.never_list_path else NeverList.default())
        self.sandbox_limits = (SandboxLimits.load(config.sandbox_limits_path)
                               if config.sandbox_limits_path else SandboxLimits())
        self.source_index = (SourceIndex.load(config.source_index_path)
                             if config.source_index_path else None)
        self.tools = tool_executor or ToolExecutor(
            store=store, run_id=self.run_id, workspace=workspace,
            scope=self.scope, identify=self.identify,
            extra_headers=self.extra_headers,
            credential_broker=self.credential_broker,
            imap_client=self.imap_client,
            browser=self.browser,
            identities=self.identities, policy=self.policy, roe=self.roe,
            proxy_pool=config.proxy_pool,
            pacing_guidelines=self.guidelines, pacer=self.pacer,
            oob_base=config.oob_base,
            codemode_enabled=bool(config.codemode),
            codemode_max_inner_calls=config.codemode_max_inner_calls,
            approval_mode=config.approval_mode,
            approval_timeout=config.approval_timeout,
            approver=self._approval_approver(reviewer_provider or worker_provider),
            kill_switch_path=config.kill_switch_path,
            disk_budget=self.disk,
            never_list=self.never_list,
            sandbox_limits=self.sandbox_limits,
            sandbox_backend=config.sandbox_backend or "auto",
            sandbox_image=getattr(config, "sandbox_image", None),
            source_index=self.source_index,
            lease_manager=MutationLeaseManager(store.path),
            lease_owner="worker")
        if tool_executor is not None:
            if getattr(self.tools, "pacer", None) is None:
                self.tools.pacer = self.pacer
                if getattr(self.tools, "gate", None) is not None:
                    self.tools.gate.pacer = self.pacer
            else:
                self.pacer = self.tools.pacer
                self.guidelines = self.pacer.guidelines
                self.pacer.notify = self._on_traffic_alert
        self.trust = TrustRuntime(
            store, self.run_id, self.scope.allowed_hosts,
            target=config.target, enabled=config.ttda_enabled,
            policy_path=config.ttda_policy_path,
            target_id=config.ttda_target_id or None,
            scope=self.scope,
            host_registry=self.tools.gate.host_registry,
            degrade=self.degrade)
        if hasattr(self.tools, "ttda_guard"):
            if getattr(self.tools, "ttda_guard", None) is None:
                self.tools.ttda_guard = (self.trust
                                         if self.trust.enabled else None)
        if config.disposable_writes and hasattr(self.tools, "disposable_workspace"):
            self.tools.disposable_workspace = DisposableWorkspace(
                self.tools.workspace, authorized=True)
        self.capabilities = CapabilityRegistry(self.tools)
        read_only_tools = {
            "read_file", "search_trace", "trace_search", "search_packs",
            "read_pack", "fetch_source", "knowledge_retrieve",
            "payload_lookup", "compose_payload", "research_search",
            "research_scrape",
            "identity_diff", "auth_diff", "oob_poll", "browser",
            "credential_status", "inbox_alias", "inbox_find_verification",
            "inbox_triager_updates",
        }
        for schema in _worker_schemas(codemode=False):
            function = schema.get("function") or {}
            name = str(function.get("name") or "")
            if not name:
                continue
            self.capabilities.register(CapabilitySpec(
                name=name,
                description=str(function.get("description") or f"runtime tool {name}"),
                read_only=name in read_only_tools,
                requires_policy=True, tool=name))
        if getattr(self.browser, "pacer", None) is None:
            self.browser.pacer = self.pacer
        if self.resume_state:
            self.tools.findings = [dict(f) for f in self.resume_state["findings"]]
            self.tools.held_findings = [dict(f) for f in self.resume_state["held_findings"]]
            self.tools.notes[:] = [dict(n) for n in self.resume_state["notes"]]
        self.proxy: RecordingProxy | None = None
        self._target_memory: dict[str, Any] = {}
        self._target_memory_block = ""
        if config.record_proxy:
            self.proxy = RecordingProxy(
                store=store, run_id=self.run_id, scope=self.scope,
                identify=self.identify, extra_headers=self.extra_headers,
                host_registry=getattr(getattr(self.tools, "gate", None),
                                      "host_registry", None),
                never_list=self.never_list, port=config.proxy_port).start()
            self.tools.proxy_url = self.proxy.url
            if self.browser is not None:
                self.browser.proxy_url = self.proxy.url
        self.worker_tool_schemas = worker_tool_schemas or _worker_schemas(
            bool(config.codemode))
        self.worker_prompt_template = worker_prompt_template or WORKER_PROMPT
        self.planner_prompt_template = planner_prompt_template or PLANNER_PROMPT
        self.skills = SkillLibrary.load(config.skills_dir)
        self.specialists = SpecialistRegistry.load(config.skills_dir)
        if allowed_specialists is not None:
            allowed = {str(name).strip().lower()
                       for name in allowed_specialists if str(name).strip()}
            allowed_skills: set[str] = set()
            selected_specialists = {
                name: specialist
                for name, specialist in self.specialists.specialists.items()
                if name in allowed}
            for specialist in selected_specialists.values():
                allowed_skills.update(
                    str(skill).strip().lower()
                    for skill in getattr(specialist, "skills", ()) or ()
                    if str(skill).strip())
            if selected_specialists:
                self.specialists = SpecialistRegistry(selected_specialists)
                selected_skills = {
                    name: skill for name, skill in self.skills.skills.items()
                    if name.lower() in allowed_skills}
                if selected_skills:
                    self.skills = SkillLibrary(selected_skills)
        self.extra_planner_tools = extra_planner_tools or []
        self.extra_planner_tool_handler = extra_planner_tool_handler
        self.intents: list[Intent] = []
        if self.resume_state:
            for raw in self.resume_state["intents"]:
                status = str(raw.get("status") or "pending")
                if status == "running":
                    status = "pending"
                self.intents.append(Intent(
                    id=str(raw.get("id") or ""),
                    title=str(raw.get("title") or ""),
                    instruction=str(raw.get("instruction") or ""),
                    reason=str(raw.get("reason") or ""),
                    skill=str(raw.get("skill") or ""),
                    specialist=str(raw.get("specialist") or ""),
                    depends_on=tuple(raw.get("depends_on") or ()),
                    blocked_reason=str(raw.get("blocked_reason") or ""),
                    status=status,
                    attempts=int(raw.get("attempts") or 0),
                    facts_written=int(raw.get("facts_written") or 0),
                    priority=int(raw.get("priority", 50)),
                    estimated_cost=float(raw.get("estimated_cost") or 0.0),
                    result_summary=str(raw.get("result_summary") or ""),
                    error=str(raw.get("error") or ""),
                    hypothesis_id=str(raw.get("hypothesis_id") or "")))
        self.hypotheses = HypothesisLedger.load(store, self.run_id)
        self._intents_lock = threading.RLock()
        self._stats_lock = threading.Lock()
        self._role_stats = {
            "planner": _RoleStats(model=getattr(self.planner, "model", "")),
            "worker": _RoleStats(model=getattr(self.worker, "model", "")),
        }
        if self.reviewer_provider is not None:
            self._role_stats["reviewer"] = _RoleStats(
                model=getattr(self.reviewer_provider, "model", ""))
        self._usage_estimated = False
        self.status_path = (Path(config.status_path) if config.status_path
                            else workspace / "lasr-status.json")
        self._budget_ref: _SharedBudget | None = None
        self.admission = IntentAdmission(
            max_intents=config.max_intents,
            max_intents_per_round=config.max_intents_per_round,
            require_reason=config.require_intent_reason)
        self.rejected_intents: list[dict[str, Any]] = []
        self.loop_guards: list[dict[str, Any]] = []
        self.step_back = StepBackAdvisor(max_prompts=3)
        self._step_back_pending: dict[str, list[str]] = {}
        self.rabbit_holes: list[dict[str, Any]] = []
        self._round_added = 0
        self._round_intent_limit = config.max_intents_per_round
        self._planner_seen_ids: set[str] = set()
        self._frontier_conclude_vetoes = 0
        self._last_frontier: dict[str, Any] = {}
        self.task_state = TaskStateTracker(self.run_id, emit=self._safe_append)
        self._code_graph = None
        self._code_root = None
        self._code_graph_store = None
        self._code_graph_info: dict[str, Any] = {
            "enabled": bool(config.code_repo_path) if config.codegraph_enabled is None
            else bool(config.codegraph_enabled),
            "repo_configured": bool(config.code_repo_path),
            "indexed": False, "nodes": 0, "skipped": 0,
            "commit": "", "error": ""}
