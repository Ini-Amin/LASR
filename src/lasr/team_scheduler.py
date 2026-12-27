"""Intent model, budgets, shared summary, and scheduler/orchestration loop."""
from __future__ import annotations

import json
import math
import os
import sqlite3
import threading
import traceback
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from .budget import BudgetExceeded
from .coverage import analyze_hunt
from .defensive import build_defensive_pack
from .delivery import finalize_delivery
from .engine import (manifest_warning_messages, safe_manifest_config)
from .hunt_flow import (HuntStageTracker, refresh_draft_report,
                        run_draft_report_stage,
                        run_recon_stage, run_verify_stage)
from .llm import LLMError
from .reliability import (CircuitOpenError, settlement_record)
from .task_runtime import (BudgetLimits, ScopedBudgetBook, ScopedBudgetExceeded,
                           TaskDAG, TaskNode, can_transition)



class TeamEngineState:
    """Attribute and cross-mixin method surface for TeamEngine domain mixins."""

    _apply_steering: Any
    _attack_chains_view: Any
    _blackboard: Any
    _budget_ref: Any
    _calibrated_estimated_cost: Any
    _calibrated_expected_value: Any
    _chat: Any
    _claim_next: Any
    _claimable_pending: Any
    _close_proxy: Any
    _code_graph: Any
    _code_graph_info: Any
    _code_graph_store: Any
    _code_root: Any
    _disk_event: Any
    _disk_pressure: Any
    _drain_step_back: Any
    _execute_tool: Any
    _fallback_provider: Any
    _frontier_conclude_vetoes: Any
    _frontier_view: Any
    _graph_context: Any
    _intents_lock: Any
    _last_frontier: Any
    _ledger_lock: Any
    _note_provider_refusal: Any
    _observe_step_back: Any
    _on_context_compacted: Any
    _on_provider_event: Any
    _on_traffic_alert: Any
    _opplan_runtime: Any
    _owns_broker: Any
    _planner_round: Any
    _planner_seen_ids: Any
    _planner_tool: Any
    _prepare_code_graph: Any
    _program_prompt_block: Any
    _progress_count: Any
    _provider_health: Any
    _record_aux_call: Any
    _record_run_manifest: Any
    _record_worker_error: Any
    _refresh_blocked_reasons: Any
    _refresh_target_memory: Any
    _reject_intent: Any
    _role_stats: Any
    _round_added: Any
    _round_intent_limit: Any
    _run_intent: Any
    _run_opplan: Any
    _run_reviewer: Any
    _run_worker_pool: Any
    _runtime_summary: Any
    _safe_append: Any
    _settlement_snapshot: Any
    _settlement_turn: Any
    _state_snapshot: Any
    _stats_lock: Any
    _step_back_pending: Any
    _target_memory: Any
    _target_memory_block: Any
    _task_dag: Any
    _task_dag_snapshot: Any
    _transition_intent: Any
    _usage_estimated: Any
    _wrap_provider: Any
    _write_status: Any
    admission: Any
    alerts: Any
    browser: Any
    capabilities: Any
    config: Any
    control: Any
    credential_broker: Any
    degrade: Any
    disk: Any
    extra_headers: Any
    extra_planner_tool_handler: Any
    extra_planner_tools: Any
    guidelines: Any
    hypotheses: Any
    identify: Any
    identities: Any
    imap_client: Any
    intents: Any
    ledger: Any
    loop_guards: Any
    never_list: Any
    opplan: Any
    pacer: Any
    planner: Any
    planner_prompt_template: Any
    policy: Any
    prices: Any
    proxy: Any
    rabbit_holes: Any
    rejected_intents: Any
    repair_provider: Any
    resume_state: Any
    reviewer_provider: Any
    roe: Any
    run_id: Any
    sandbox_limits: Any
    scope: Any
    skills: Any
    source_index: Any
    specialist_providers: Any
    specialists: Any
    status_path: Any
    steering: Any
    step_back: Any
    store: Any
    task_state: Any
    tokenizer: Any
    tools: Any
    trust: Any
    usage: Any
    worker: Any
    worker_models: Any
    worker_pool: Any
    worker_prompt_template: Any
    worker_tool_schemas: Any



MAX_REQUEUES = 2

@dataclass
class Intent:
    id: str
    title: str
    instruction: str
    reason: str = ""
    skill: str = ""
    specialist: str = ""
    depends_on: tuple[str, ...] = ()
    blocked_reason: str = ""
    status: str = "pending"  # pending | running | done | done_empty | failed | blocked
    attempts: int = 0
    facts_written: int = 0
    result_summary: str = ""
    error: str = ""
    priority: int = 50
    estimated_cost: float = 0.0
    hypothesis_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "title": self.title, "instruction": self.instruction,
                "reason": self.reason,
                "skill": self.skill, "specialist": self.specialist,
                "depends_on": list(self.depends_on),
                "blocked_reason": self.blocked_reason,
                "status": self.status, "attempts": self.attempts,
                "facts_written": self.facts_written,
                "result_summary": self.result_summary, "error": self.error,
                "priority": self.priority,
                "estimated_cost": self.estimated_cost,
                "hypothesis_id": self.hypothesis_id}

class _BudgetStop(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason

class _SharedBudget:
    """Thread-safe global counters shared by planner and workers."""

    def __init__(self, *, max_llm_calls: int, max_tool_calls: int, deadline: float,
                 provider_budgets: dict[str, dict[str, Any]] | None = None,
                 engagement: BudgetLimits | None = None):
        self.max_llm_calls = max_llm_calls
        self.max_tool_calls = max_tool_calls
        self.deadline = deadline
        self.llm_calls = 0
        self.tool_calls = 0
        self.stop_reason = ""
        self.error = ""
        self.book = ScopedBudgetBook(
            engagement=engagement, providers=provider_budgets or {})
        self._lock = threading.Lock()

    def _check_locked(self) -> None:
        if self.stop_reason:
            raise _BudgetStop(self.stop_reason)
        if time.monotonic() >= self.deadline:
            self.stop_reason = "timeout"
            raise _BudgetStop("timeout")

    def reserve_llm(self, provider_key: str = "") -> None:
        with self._lock:
            self._check_locked()
            if self.llm_calls >= self.max_llm_calls:
                self.stop_reason = "budget_llm_calls"
                raise _BudgetStop("budget_llm_calls")
            provider_budget = (self.book.providers.get(provider_key)
                               if provider_key else None)
            if provider_budget is not None:
                try:
                    provider_budget.reserve(requests=1)
                except ScopedBudgetExceeded as exc:
                    self.stop_reason = "budget_provider"
                    self.error = str(exc)
                    raise _BudgetStop("budget_provider") from exc
            try:
                self.book.engagement.reserve(requests=1)
            except ScopedBudgetExceeded as exc:
                if provider_budget is not None:
                    provider_budget.refund(requests=1)
                reason = ("budget_llm_calls" if exc.limit == "requests"
                          else "budget_engagement")
                self.stop_reason = reason
                self.error = str(exc)
                raise _BudgetStop(reason) from exc
            self.llm_calls += 1

    def record_provider_usage(self, provider_key: str, *, tokens: int,
                              cost_usd: float) -> None:
        try:
            self.book.engagement.record(tokens=tokens, cost_usd=cost_usd)
            self.book.engagement.check()
        except ScopedBudgetExceeded as exc:
            with self._lock:
                if not self.stop_reason:
                    if exc.limit == "cost_usd":
                        self.stop_reason = "budget_cost_usd"
                    elif exc.limit == "tokens":
                        self.stop_reason = "budget_tokens"
                    else:
                        self.stop_reason = "budget_engagement"
                    self.error = str(exc)
            raise _BudgetStop(self.stop_reason) from exc
        if not provider_key:
            return
        provider_budget = self.book.providers.get(provider_key)
        if provider_budget is None:
            return
        try:
            provider_budget.record(tokens=tokens, cost_usd=cost_usd)
            provider_budget.check()
        except ScopedBudgetExceeded as exc:
            with self._lock:
                if not self.stop_reason:
                    self.stop_reason = "budget_provider"
                    self.error = str(exc)
            raise _BudgetStop("budget_provider") from exc

    def reserve_tool(self) -> None:
        with self._lock:
            self._check_locked()
            if self.tool_calls >= self.max_tool_calls:
                self.stop_reason = "budget_tool_calls"
                raise _BudgetStop("budget_tool_calls")
            self.tool_calls += 1

    def stop(self, reason: str, error: str = "") -> None:
        with self._lock:
            if not self.stop_reason:
                self.stop_reason = reason
            if error and not self.error:
                self.error = error

    def reserve_settlement(self) -> None:
        """Allow one final summary call even after a timeout, if budget remains."""
        with self._lock:
            if self.stop_reason in {"budget_llm_calls", "budget_cost_usd",
                                    "budget_tool_calls"}:
                raise _BudgetStop(self.stop_reason)
            if self.llm_calls >= self.max_llm_calls:
                raise _BudgetStop("budget_llm_calls")
            self.llm_calls += 1

@dataclass
class _RoleStats:
    model: str = ""
    llm_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {"model": self.model, "llm_calls": self.llm_calls,
                "input_tokens": self.input_tokens, "output_tokens": self.output_tokens}

@dataclass
class TeamSummary:
    run_id: str
    status: str
    goal: str
    target: str | None
    scope: list[str]
    workspace: str
    mode: str = "team"
    rounds: int = 0
    steps: int = 0
    llm_calls: int = 0
    tool_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    usage_estimated: bool = False
    intents: list[dict[str, Any]] = field(default_factory=list)
    intents_by_state: dict[str, int] = field(default_factory=dict)
    facts: int = 0
    notes: int = 0
    hints: int = 0
    reasons: int = 0
    findings: list[dict[str, Any]] = field(default_factory=list)
    held_findings: list[dict[str, Any]] = field(default_factory=list)
    duplicate_findings: int = 0
    per_role: dict[str, dict[str, Any]] = field(default_factory=dict)
    goal_proven: bool = False
    alerts: list[str] = field(default_factory=list)
    final_message: str = ""
    error: str = ""
    elapsed_seconds: float = 0.0
    codemode: dict[str, Any] = field(default_factory=dict)
    blackboard: dict[str, int] = field(default_factory=dict)
    intents_rejected: int = 0
    loop_guards: list[dict[str, Any]] = field(default_factory=list)
    rabbit_holes: list[dict[str, Any]] = field(default_factory=list)
    coverage: dict[str, Any] = field(default_factory=dict)
    frontier: dict[str, Any] = field(default_factory=dict)
    frontier_open: bool = False
    universal_coverage: bool = False
    defensive: dict[str, Any] = field(default_factory=dict)
    proof_summary: dict[str, Any] = field(default_factory=dict)
    reviewer: dict[str, Any] = field(default_factory=dict)
    delivery: dict[str, Any] = field(default_factory=dict)
    delivery_completeness: dict[str, Any] = field(default_factory=dict)
    cost_usd: float = 0.0
    usd: dict[str, Any] = field(default_factory=dict)
    disk: dict[str, Any] = field(default_factory=dict)
    degraded: bool = False
    degradations: list[dict[str, Any]] = field(default_factory=list)
    settlement: dict[str, Any] = field(default_factory=dict)
    provider_health: dict[str, Any] = field(default_factory=dict)
    worker_models: list[str] = field(default_factory=list)
    runtime: dict[str, Any] = field(default_factory=dict)
    resumed_from: str = ""
    manifest: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    pipeline: dict[str, Any] = field(default_factory=dict)
    draft_report: dict[str, Any] = field(default_factory=dict)

    @property
    def budget_stop_reason(self) -> str:
        return self.status if self.status.startswith("budget") or self.status == "timeout" else ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id, "status": self.status, "mode": self.mode,
            "goal": self.goal, "target": self.target, "scope": self.scope,
            "workspace": self.workspace, "resumed_from": self.resumed_from,
            "manifest": self.manifest, "warnings": self.warnings,
            "rounds": self.rounds, "steps": self.steps,
            "llm_calls": self.llm_calls, "tool_calls": self.tool_calls,
            "input_tokens": self.input_tokens, "output_tokens": self.output_tokens,
            "usage_estimated": self.usage_estimated,
            "intents": self.intents, "intents_by_state": self.intents_by_state,
            "facts": self.facts, "notes": self.notes,
            "hints": self.hints, "reasons": self.reasons,
            "findings": self.findings, "held_findings": self.held_findings,
            "duplicate_findings": self.duplicate_findings,
            "per_role": self.per_role, "goal_proven": self.goal_proven,
            "alerts": self.alerts,
            "budget_stop_reason": self.budget_stop_reason,
            "final_message": self.final_message, "error": self.error,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "codemode": self.codemode,
            "blackboard": self.blackboard,
            "intents_rejected": self.intents_rejected,
            "loop_guards": self.loop_guards,
            "rabbit_holes": self.rabbit_holes,
            "coverage": self.coverage,
            "frontier": self.frontier,
            "frontier_open": self.frontier_open,
            "universal_coverage": self.universal_coverage,
            "defensive": self.defensive,
            "proof_summary": self.proof_summary,
            "reviewer": self.reviewer,
            "delivery": self.delivery,
            "delivery_completeness": self.delivery_completeness,
            "pipeline": self.pipeline,
            "draft_report": self.draft_report,
            "cost_usd": self.cost_usd,
            "usd": self.usd,
            "disk": self.disk,
            "degraded": self.degraded,
            "degradations": self.degradations,
            "settlement": self.settlement,
            "provider_health": self.provider_health,
            "worker_models": self.worker_models,
            "runtime": self.runtime,
        }

def _bounded_json(payload: dict[str, Any], cap: int) -> str:
    """Serialize a snapshot within cap without cutting JSON mid-token."""
    cap = max(2, int(cap))

    def dump(value: Any) -> str:
        return json.dumps(value, indent=1)

    text = dump(payload)
    if len(text) <= cap:
        return text
    data = json.loads(json.dumps(payload))
    # Newest entries are the useful ones for delta/facts/hints/reasons/
    # findings, so trim from the front; frontier and uncovered lists are
    # priority-ordered, so trim from the end.
    list_paths = [(("facts",), True), (("hints",), True),
                  (("reasons",), True), (("findings",), True),
                  (("delta",), True), (("frontier", "frontier"), False),
                  (("coverage", "uncovered"), False),
                  (("attack_chains", "chains"), False)]
    for path, keep_newest in list_paths:
        container: Any = data
        for key in path[:-1]:
            container = container.get(key) if isinstance(container, dict) else None
        if not isinstance(container, dict):
            continue
        items = container.get(path[-1])
        if not isinstance(items, list):
            continue
        while items and len(dump(data)) > cap:
            if keep_newest:
                items.pop(0)
            else:
                items.pop()
    for key in ("delta", "hints", "reasons", "findings", "frontier",
                "coverage", "traffic", "attack_chains"):
        if len(dump(data)) <= cap:
            break
        if key in data:
            data[key] = [] if key in {"delta", "hints", "reasons", "findings"} else {}
    if len(dump(data)) > cap:
        for item in data.get("intents") or []:
            for field_name in ("instruction", "result_summary", "error"):
                if isinstance(item.get(field_name), str) and len(item[field_name]) > 80:
                    item[field_name] = item[field_name][:77] + "..."
        for item in data.get("facts") or []:
            if isinstance(item.get("text"), str) and len(item["text"]) > 120:
                item["text"] = item["text"][:117] + "..."
    text = dump(data)
    if len(text) <= cap:
        return text
    for key in ("intents", "facts", "blackboard_counts", "scope_mode"):
        if len(dump(data)) <= cap:
            break
        data.pop(key, None)
    text = dump(data)
    if len(text) <= cap:
        return text
    return dump({"truncated": True}) if cap >= 20 else "{}"


class SchedulerMixin(TeamEngineState):
    def _program_prompt_block(self) -> str:
        base = self.guidelines.prompt_block()
        broker = getattr(self, "credential_broker", None)
        if broker is None:
            return base
        broker_block = broker.prompt_block()
        if not broker_block:
            return base
        return f"{base}\n\n{broker_block}" if base else broker_block

    def _apply_steering(self, budget: _SharedBudget) -> None:
        """Consume operator steering and honor pause/stop before the next turn."""
        self.steering.poll()
        if self.steering.stop_requested:
            budget.stop("operator_stopped", "operator requested stop")
            return
        if self.steering.paused:
            outcome = self.steering.wait_if_paused(deadline=budget.deadline)
            if outcome == "stop":
                budget.stop("operator_stopped", "operator requested stop")
            elif outcome == "timeout":
                budget.stop("timeout", "timeout while paused")

    def _progress_count(self) -> int:
        """Facts, notes, and findings count as progress; hints/reasons do not."""
        counts = self._blackboard().counts()
        return (counts["facts"] + counts["notes"]
                + len(self.tools.findings) + len(self.tools.held_findings)
                + len(self.tools.duplicate_findings))

    def _transition_intent(self, intent: Intent, new_status: str, *,
                           reason: str = "", from_state: str | None = None) -> None:
        """Apply a validated state transition and record a checkpoint event."""
        previous = from_state if from_state is not None else intent.status
        intent.status = new_status
        if previous == new_status:
            return
        try:
            if can_transition(previous, new_status):
                self.task_state.checkpoint(
                    intent.id, intent.title, previous, new_status,
                    attempt=intent.attempts, reason=reason,
                    facts_written=intent.facts_written)
            else:
                self._safe_append("hunt.illegal_transition", {
                    "run_id": self.run_id, "intent_id": intent.id,
                    "from_state": previous, "to_state": new_status,
                    "reason": reason[:300]})
        except Exception:
            pass
        try:
            if (getattr(self, "_summary_ref", None) is not None
                    and getattr(self, "_budget_ref", None) is not None):
                self._refresh_live_draft(self._summary_ref)
        except Exception:
            pass

    def _refresh_live_draft(self, summary: Any) -> None:
        """Refresh report-draft.md/json incrementally per round/checkpoint."""
        try:
            refresh_draft_report(
                workspace=self.tools.workspace,
                run_id=self.run_id,
                goal=self.config.goal,
                target=self.config.target or "",
                status="running",
                summary=(summary.final_message
                         or f"Hunt in progress (round {summary.rounds})"),
                findings=list(self.tools.findings),
                held_findings=list(self.tools.held_findings),
                limitations=["Draft refreshed live; not final until run ends."],
                credential_broker=getattr(self, "credential_broker", None),
                disk_pressure=self._disk_pressure,
            )
        except Exception:
            pass

    def _write_status(self) -> None:
        """Live status JSON: per-intent state, blocked reason, token usage."""
        try:
            self._refresh_blocked_reasons()
            with self._intents_lock:
                intents = [i.to_dict() for i in self.intents]
            budget = self._budget_ref
            payload = {
                "run_id": self.run_id, "updated_at": time.time(),
                "llm_calls": budget.llm_calls if budget else 0,
                "tool_calls": budget.tool_calls if budget else 0,
                "stop_reason": budget.stop_reason if budget else "",
                "per_role": {r: st.to_dict()
                             for r, st in self._role_stats.items()},
                "input_tokens": sum(st.input_tokens
                                    for st in self._role_stats.values()),
                "output_tokens": sum(st.output_tokens
                                     for st in self._role_stats.values()),
                "intents": intents,
                "findings": len(self.tools.findings),
                "held_findings": len(self.tools.held_findings),
                "alerts": list(self.alerts),
                "codemode": {"enabled": bool(self.config.codemode),
                             **getattr(self.tools, "codemode_stats", {})},
                "blackboard": self._blackboard().counts(),
                "intents_rejected": len(self.rejected_intents),
                "loop_guards": list(self.loop_guards),
                "cost_usd": round(self.usage.cost_usd, 6),
                "token_accounting": self.usage.summary().get("token_accounting", {}),
                "degraded": bool(self.degrade.events),
            }
            self.status_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.status_path.with_name(
                f"{self.status_path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp")
            tmp.write_text(json.dumps(payload, indent=1), encoding="utf-8")
            tmp.replace(self.status_path)
        except Exception:
            pass  # status is observability, never a run failure

    def _refresh_blocked_reasons(self) -> None:
        with self._intents_lock:
            by_id = {i.id: i for i in self.intents}
            for intent in self.intents:
                if intent.status != "pending":
                    if intent.status != "blocked":
                        intent.blocked_reason = ""
                    continue
                reasons = []
                for dep_id in intent.depends_on:
                    dep = by_id.get(dep_id)
                    if dep is None:
                        reasons.append(f"dependency {dep_id} missing")
                    elif dep.status != "done":
                        reasons.append(
                            f"waiting on dependency '{dep.title}' ({dep.status})")
                intent.blocked_reason = "; ".join(reasons)

    def _calibrated_expected_value(self, intent: Intent) -> float:
        """Map planner priority (0-100 scale) to a specialist-weighted value."""
        priority = float(intent.priority or 0.0)
        if not math.isfinite(priority) or priority <= 0:
            return 0.0
        specialist = (self.specialists.get(intent.specialist)
                      if intent.specialist else None)
        weight = 1.0 if specialist is not None else 0.5
        return (priority / 50.0) * weight

    def _calibrated_estimated_cost(self, intent: Intent) -> float:
        """Estimate one intent in USD from historical worker tokens and prices."""
        declared = float(intent.estimated_cost or 0.0)
        if not math.isfinite(declared) or declared < 0:
            declared = 0.0
        with self._stats_lock:
            worker = self._role_stats.get("worker")
            worker_model = worker.model if worker is not None else ""
            worker_input = worker.input_tokens if worker is not None else 0
            worker_output = worker.output_tokens if worker is not None else 0
        completed = [item for item in self.intents
                     if item.status in {"done", "done_empty", "failed"}]
        if completed and (worker_input or worker_output):
            average_input = worker_input / len(completed)
            average_output = worker_output / len(completed)
            cost, priced = self.prices.cost(
                worker_model, int(round(average_input)),
                int(round(average_output)))
            if priced:
                return max(0.0, float(cost))
        # Without completed-intent token history there is nothing to calibrate
        # against. Normalize the planner's cost on the same /50 scale as
        # _calibrated_expected_value so the original priority/cost ratio (and
        # therefore cost-aware skipping) is preserved.
        return declared / 50.0

    def _task_dag(self) -> TaskDAG:
        with self._intents_lock:
            by_id = {intent.id: intent for intent in self.intents}
            dag = TaskDAG()
            for intent in self.intents:
                deps = tuple(dep for dep in intent.depends_on if dep in by_id)
                state = "done" if intent.status == "done" else "pending"
                dag.add(TaskNode(
                    id=intent.id, title=intent.title, depends_on=deps,
                    expected_value=self._calibrated_expected_value(intent),
                    estimated_cost=self._calibrated_estimated_cost(intent),
                    specialist=intent.specialist, state=state))
            return dag

    def _task_dag_snapshot(self) -> dict[str, Any]:
        try:
            dag = self._task_dag()
            return {
                "order": dag.topological_order(),
                "ready": [node.id for node in dag.next_ready()],
                "nodes": len(dag.nodes),
            }
        except Exception as exc:
            return {"error": f"{type(exc).__name__}: {exc}"}

    def _claim_next(self) -> Intent | None:
        with self._intents_lock:
            by_id = {i.id: i for i in self.intents}
            try:
                dag_ready = set(node.id for node in self._task_dag().next_ready())
            except Exception:
                dag_ready = set(i.id for i in self.intents)
            ready = [
                intent for intent in self.intents
                if intent.id in dag_ready
                and intent.status == "pending"
                and all(by_id.get(d) is not None and by_id[d].status == "done"
                        for d in intent.depends_on)]
            # Cost-aware skip: drop pending intents whose estimated cost
            # meets or exceeds expected value (planner priority), so work
            # never starts just because it exists.
            dag = None
            try:
                dag = self._task_dag()
            except Exception:
                dag = None
            viable: list[Intent] = []
            for candidate in ready:
                node = dag.nodes.get(candidate.id) if dag is not None else None
                if node is not None and not TaskDAG.worth_running(node):
                    previous = candidate.status
                    candidate.blocked_reason = "skipped: estimated cost >= expected value"
                    self._transition_intent(
                        candidate, "cancelled",
                        reason="cost_aware_skip", from_state=previous)
                    self._safe_append("hunt.intent_skipped", {
                        "run_id": self.run_id, "intent_id": candidate.id,
                        "title": candidate.title,
                        "expected_value": node.expected_value,
                        "estimated_cost": node.estimated_cost,
                        "reason": "estimated cost >= expected value"})
                    continue
                viable.append(candidate)
            ready = viable
            if not ready:
                return None
            starvation: dict[str, Any] = {}
            if getattr(self.config, "host_attention", False):
                from .attention import (AttentionPolicy, assess_host_starvation,
                                        build_attention_ledger, claim_penalty,
                                        host_of_text)
                policy = AttentionPolicy(
                    max_intents_per_host=self.config.attention_max_intents_per_host,
                    max_tool_calls_per_host=self.config.attention_max_tool_calls_per_host,
                    max_share=self.config.attention_max_share,
                    min_checks_per_host=self.config.attention_min_checks_per_host)
                ledger = build_attention_ledger(
                    self.store.list_events(limit=1_000_000), self.scope,
                    run_id=self.run_id)
                starvation = assess_host_starvation(ledger, policy)
                if starvation["needs_rebalance"]:
                    self._safe_append("hunt.host_starvation", {
                        "run_id": self.run_id, "role": "scheduler",
                        "dominant": starvation["dominant"],
                        "starving": starvation["starving"],
                        "total_effort": starvation["total_effort"]})
            # Cost-aware order among ready intents: higher priority first,
            # then lower estimated cost, then planner creation order.
            # When a host is starving, dominant-host intents are deferred.
            order = {intent.id: index for index, intent in enumerate(self.intents)}
            intent = min(ready, key=lambda item: (
                *claim_penalty(host_of_text(
                    f"{item.title} {item.instruction}", self.scope), starvation),
                -int(item.priority), float(item.estimated_cost),
                order.get(item.id, 0)))
            intent.blocked_reason = ""
            intent.attempts += 1
            self._transition_intent(
                intent, "running", reason="claimed", from_state="pending")
            return intent

    def _claimable_pending(self) -> bool:
        with self._intents_lock:
            by_id = {i.id: i for i in self.intents}
            return any(i.status == "pending" and all(
                by_id.get(d) is not None and by_id[d].status == "done"
                for d in i.depends_on) for i in self.intents)

    def _run_worker_pool(self, budget: _SharedBudget) -> None:
        def work(slot: int) -> None:
            while not budget.stop_reason:
                intent = self._claim_next()
                if intent is None:
                    return
                try:
                    self._run_intent(intent, budget, slot)
                except Exception as exc:  # last-resort guard, run continues
                    if getattr(exc, "credential_error", False):
                        raise  # quota/auth: abort run, caller maps to credential_error
                    self._record_worker_error(intent, exc)

        with ThreadPoolExecutor(max_workers=self.config.workers,
                                thread_name_prefix="lasr-worker") as pool:
            futures = [pool.submit(work, slot)
                       for slot in range(self.config.workers)]
            for future in futures:
                try:
                    future.result()
                except Exception as exc:
                    if getattr(exc, "credential_error", False):
                        raise
                    pass  # already recorded per intent; never kill the run

    def _record_worker_error(self, intent: Intent, exc: BaseException) -> None:
        """Record a worker crash; write-back credit already earned stands."""
        intent.error = f"{type(exc).__name__}: {exc}"
        intent.facts_written = self.tools.count_for_intent(intent.id)
        try:
            self.store.append("hunt.worker_error", {
                "run_id": self.run_id, "intent_id": intent.id,
                "title": intent.title, "attempt": intent.attempts,
                "error": intent.error,
                "traceback": traceback.format_exc()[-4000:],
                "facts_written": intent.facts_written})
        except Exception:
            pass
        with self._intents_lock:
            previous_state = intent.status
            if intent.facts_written > 0:
                # Findings/facts already recorded: done, not requeued.
                intent.status = "done"
                event = "hunt.intent_completed"
            elif intent.attempts <= MAX_REQUEUES:
                intent.status = "pending"
                event = "hunt.intent_requeued"
            else:
                intent.status = "failed"
                event = "hunt.intent_failed"
            self._transition_intent(
                intent, intent.status, reason=intent.error[:200] or "worker_error",
                from_state=previous_state if previous_state != intent.status else None)
        try:
            self.store.append(event, {
                "run_id": self.run_id, "intent_id": intent.id,
                "title": intent.title, "status": intent.status,
                "attempt": intent.attempts, "error": intent.error,
                "facts_written": intent.facts_written})
        except Exception:
            pass

    def run(self) -> TeamSummary:
        config = self.config
        summary = TeamSummary(
            run_id=self.run_id, status="error", goal=config.goal, target=config.target,
            scope=list(self.scope.allowed_hosts), workspace=str(self.tools.workspace))
        started = time.monotonic()
        engagement_limits = BudgetLimits(
            max_requests=float(config.max_llm_calls or config.max_steps),
            max_tokens=(float(config.max_tokens)
                        if config.max_tokens is not None else None),
            max_seconds=float(config.timeout_seconds),
            max_cost_usd=(float(config.max_cost_usd)
                          if config.max_cost_usd is not None
                          and float(config.max_cost_usd) > 0 else None))
        budget = _SharedBudget(
            max_llm_calls=config.max_llm_calls or config.max_steps,
            max_tool_calls=config.max_tool_calls,
            deadline=started + config.timeout_seconds,
            provider_budgets=config.provider_budgets,
            engagement=engagement_limits)
        prior_rounds = 0
        if self.resume_state:
            counters = self.resume_state["counters"]
            prior_summary = self.resume_state.get("summary") or {}
            summary.resumed_from = self.resume_state["run_id"]
            summary.rounds = counters["rounds"]
            prior_rounds = counters["rounds"]
            summary.goal_proven = bool(prior_summary.get("goal_proven"))
            summary.final_message = str(prior_summary.get("final_message") or "")
            budget.llm_calls = counters["llm_calls"]
            budget.tool_calls = counters["tool_calls"]
            self._usage_estimated = bool(counters["usage_estimated"])
            for role, raw in (self.resume_state.get("per_role") or {}).items():
                current = self._role_stats.get(role, _RoleStats())
                self._role_stats[role] = _RoleStats(
                    model=str(raw.get("model") or current.model),
                    llm_calls=int(raw.get("llm_calls") or 0),
                    input_tokens=int(raw.get("input_tokens") or 0),
                    output_tokens=int(raw.get("output_tokens") or 0))
        models = {
            "planner": getattr(self.planner, "model", ""),
            "worker": getattr(self.worker, "model", ""),
        }
        if self.reviewer_provider is not None:
            models["reviewer"] = getattr(self.reviewer_provider, "model", "")
        if self.repair_provider is not None:
            models["repair"] = getattr(self.repair_provider, "model", "")
        safe_config = safe_manifest_config(
            config, scope=list(self.scope.allowed_hosts), models=models)
        summary.manifest = self._record_run_manifest(safe_config)
        summary.warnings = manifest_warning_messages(
            list(summary.manifest.get("warnings") or []))
        self._budget_ref = budget
        self._write_status()
        self._safe_append("hunt.started", {
            "run_id": self.run_id, "mode": "team", "goal": config.goal,
            "target": config.target, "scope": list(self.scope.allowed_hosts),
            "identify": f"{self.identify[0]}: {self.identify[1]}",
            "planner_model": getattr(self.planner, "model", ""),
            "worker_model": getattr(self.worker, "model", ""),
            "worker_models": list(self.worker_models),
            "workers": config.workers,
            "budgets": {"max_steps_per_intent": config.max_steps,
                        "max_llm_calls": budget.max_llm_calls,
                        "max_tool_calls": config.max_tool_calls,
                        "max_tool_calls_per_intent": config.max_tool_calls_per_intent,
                        "max_browser_tabs": config.max_browser_tabs,
                        "max_rounds": config.max_rounds,
                        "max_intents": config.max_intents,
                        "max_intents_per_round": config.max_intents_per_round,
                        "loop_guard_repeats": config.loop_guard_repeats,
                        "max_no_progress_rounds": config.max_no_progress_rounds,
                        "timeout_seconds": config.timeout_seconds,
                        "max_llm_calls_per_intent": config.max_llm_calls_per_intent,
                        "max_tokens_per_intent": config.max_tokens_per_intent,
                        "max_cost_usd_per_intent": config.max_cost_usd_per_intent,
                        "max_seconds_per_intent": config.max_seconds_per_intent,
                        "provider_budgets": config.provider_budgets,
                        "max_tokens": config.max_tokens,
                        "max_cost_usd": config.max_cost_usd},
            "workspace": str(self.tools.workspace)})
        if self.resume_state:
            self._safe_append("hunt.resumed", {
                "run_id": self.run_id, "mode": "team",
                "previous_status": self.resume_state["status"],
                "counters": self.resume_state["counters"],
                "intents": len(self.resume_state["intents"]),
                "findings": len(self.resume_state["findings"]),
                "held_findings": len(self.resume_state["held_findings"]),
                "notes": len(self.resume_state["notes"])})
        self._refresh_target_memory()
        self._disk_event("start")
        self._prepare_code_graph()
        stage_tracker = HuntStageTracker(self.run_id, self._safe_append)
        run_recon_stage(
            stage_tracker,
            tools=self.tools,
            target=config.target,
            scope=list(self.scope.allowed_hosts),
            identify=self.identify,
            extra_headers=getattr(self, "extra_headers", None),
            credential_broker=getattr(self, "credential_broker", None),
            imap_client=getattr(self, "imap_client", None),
            program_name=config.program_name,
            auto_recon=bool(config.auto_recon),
            resumed=bool(self.resume_state),
            blackboard=self._blackboard(),
        )
        no_progress_rounds = 0
        self._summary_ref = summary
        stage_tracker.start("hunt", {"mode": "team", "workers": config.workers,
                                     "max_rounds": config.max_rounds})
        try:
            if self.opplan is not None and not self.resume_state:
                self._run_opplan(budget)
            for round_number in range(prior_rounds + 1, config.max_rounds + 1):
                summary.rounds = round_number
                self._apply_steering(budget)
                if budget.stop_reason:
                    summary.status = budget.stop_reason
                    summary.error = budget.error
                    break
                progress_before = self._progress_count()
                outcome = self._planner_round(budget, round_number)
                if outcome.get("provider_refused"):
                    finish = str(outcome.get("provider_refusal") or "")
                    summary.status = "provider_refused"
                    summary.error = (
                        "provider refused the planner turn (finish_reason="
                        f"{finish}); the run is not complete")
                    self.alerts.append(
                        "OPERATOR ALERT: provider refused the planner turn "
                        f"(finish_reason={finish}); resending the same request "
                        "unchanged is expected to be refused again")
                    break
                if outcome["summary"]:
                    summary.final_message = outcome["summary"]
                summary.goal_proven = summary.goal_proven or outcome["goal_proven"]
                self._refresh_live_draft(summary)
                if getattr(self.tools, "submitted_answer", None) is not None:
                    summary.status = "finished"
                    summary.goal_proven = True
                    break
                self._run_worker_pool(budget)
                self._refresh_live_draft(summary)
                if getattr(self.tools, "submitted_answer", None) is not None:
                    summary.status = "finished"
                    summary.goal_proven = True
                    break
                if budget.stop_reason:
                    summary.status = budget.stop_reason
                    summary.error = budget.error
                    break
                claimable = self._claimable_pending()
                if outcome["concluded"] and not claimable:
                    if config.frontier_gate_conclude \
                            and self._frontier_conclude_vetoes < 1:
                        try:
                            frontier_now = self._frontier_view()
                        except Exception:
                            frontier_now = {}
                        counts_now = frontier_now.get("counts") or {}
                        actionable = int(counts_now.get("actionable") or 0)
                        # Veto the first conclude when the frontier shows
                        # identity-isolation (blocked + untested) or a purely
                        # untested surface. A second conclude accepts the open
                        # frontier explicitly; the summary keeps
                        # frontier_open/universal_coverage so finished is
                        # never mistaken for universal coverage.
                        gate_open = (
                            int(counts_now.get("blocked") or 0) > 0
                            or (bool(frontier_now.get("attempted"))
                                and int(counts_now.get("tested") or 0) == 0
                                and int(counts_now.get("finding") or 0) == 0))
                        starving_hosts: list[str] = []
                        if getattr(config, "host_attention", False):
                            from .attention import (AttentionPolicy,
                                                    assess_host_starvation,
                                                    build_attention_ledger)
                            policy = AttentionPolicy(
                                max_intents_per_host=config.attention_max_intents_per_host,
                                max_tool_calls_per_host=config.attention_max_tool_calls_per_host,
                                max_share=config.attention_max_share,
                                min_checks_per_host=config.attention_min_checks_per_host)
                            ledger = build_attention_ledger(
                                self.store.list_events(limit=1_000_000),
                                self.scope, run_id=self.run_id)
                            starving_hosts = assess_host_starvation(
                                ledger, policy)["starving"]
                        if (gate_open and actionable
                                and not frontier_now.get("saturated")) \
                                or starving_hosts:
                            self._frontier_conclude_vetoes += 1
                            self._safe_append("hunt.frontier_open", {
                                "run_id": self.run_id, "role": "planner",
                                "round": round_number, "actionable": actionable,
                                "reason": "planner_conclude",
                                "counts": frontier_now.get("counts", {}),
                                "reachability": frontier_now.get("reachability", {}),
                                "frontier": frontier_now.get("frontier", [])[:5],
                                "starving_hosts": starving_hosts,
                                "message": "planner conclude vetoed once: "
                                           "blind-spot frontier still open or "
                                           "hosts under-checked"})
                            try:
                                self._blackboard().add_hint(
                                    "Frontier gate: blind-spot cells remain "
                                    "open (see snapshot frontier). Queue "
                                    "intents closing the top cells, or "
                                    "conclude again explicitly accepting "
                                    "the open frontier.",
                                    origin="runtime", role="planner")
                            except Exception:
                                pass
                            continue
                    summary.status = "finished"
                    break
                if outcome["added"] == 0 and not claimable:
                    # Planner offered nothing new. Record an open frontier
                    # explicitly instead of treating finished as full coverage.
                    try:
                        frontier_now = self._frontier_view()
                    except Exception:
                        frontier_now = {}
                    if frontier_now.get("open") and not frontier_now.get("saturated"):
                        self._safe_append("hunt.frontier_open", {
                            "run_id": self.run_id, "role": "planner",
                            "round": round_number,
                            "reason": "no_claimable_intents",
                            "actionable": int((frontier_now.get("counts") or {}).get(
                                "actionable") or 0),
                            "counts": frontier_now.get("counts", {}),
                            "reachability": frontier_now.get("reachability", {}),
                            "frontier": frontier_now.get("frontier", [])[:5],
                            "message": "run finished with an open blind-spot frontier"})
                    summary.status = "finished"
                    break
                if self._progress_count() > progress_before:
                    no_progress_rounds = 0
                else:
                    no_progress_rounds += 1
                    self._observe_step_back(
                        "no_progress", scope="planner",
                        detail=f"{no_progress_rounds} round(s) without progress",
                        window=f"round:{round_number}",
                        queue_to="planner")
                    if no_progress_rounds >= config.max_no_progress_rounds:
                        summary.status = "no_progress"
                        break
            else:
                summary.status = "budget_rounds"
        except _BudgetStop as stop:
            summary.status = stop.reason
            summary.error = budget.error
        except BudgetExceeded as exc:
            summary.status = "budget_cost_usd"
            summary.error = str(exc)
            self.degrade.record("cost_budget_exceeded", "stop", str(exc))
        except LLMError as exc:
            if getattr(exc, "credential_error", False):
                summary.status = "credential_error"
                summary.error = str(exc)
            elif isinstance(exc, CircuitOpenError):
                summary.status = "provider_unavailable"
                summary.error = str(exc)
                self.degrade.record("provider_circuit_open", "stop", str(exc))
            else:
                summary.status = "error"
                summary.error = f"planner LLM failed: {exc}"
        except (OSError, sqlite3.OperationalError) as exc:
            text = str(exc)
            summary.status = "disk_full" if "full" in text.lower() else "disk_error"
            summary.error = f"{type(exc).__name__}: {text}"
            self.degrade.record("disk_error", "stop", summary.error)
        except Exception as exc:  # summary must still be written
            if getattr(exc, "credential_error", False):
                summary.status = "credential_error"
                summary.error = str(exc)
            else:
                summary.status = "error"
                summary.error = f"{type(exc).__name__}: {exc}"
        stage_tracker.complete("hunt", status=summary.status, details={
            "rounds": summary.rounds,
            "tool_calls": budget.tool_calls,
            "findings": len(self.tools.findings),
            "held_findings": len(self.tools.held_findings),
        })
        try:
            with self._intents_lock:
                summary.intents = [intent.to_dict() for intent in self.intents]
            states: dict[str, int] = {}
            for intent in summary.intents:
                states[intent["status"]] = states.get(intent["status"], 0) + 1
            summary.intents_by_state = states
            summary.findings = list(self.tools.findings)
            summary.held_findings = list(self.tools.held_findings)
            summary.duplicate_findings = len(self.tools.duplicate_findings)
            summary.alerts = list(self.alerts)
            summary.codemode = {"enabled": bool(config.codemode),
                                **getattr(self.tools, "codemode_stats", {})}
            counts = self._blackboard().counts()
            summary.blackboard = counts
            summary.notes = counts["notes"]
            summary.facts = counts["facts"] + counts["notes"]
            summary.hints = counts["hints"]
            summary.reasons = counts["reasons"]
            summary.intents_rejected = len(self.rejected_intents)
            summary.loop_guards = list(self.loop_guards)
            summary.rabbit_holes = list(self.rabbit_holes)
            try:
                summary.settlement = self._settlement_turn(budget, summary)
            except Exception as exc:
                self.degrade.record("settlement_failed", "skip_settlement",
                                    f"{type(exc).__name__}: {exc}")
                summary.settlement = settlement_record(
                    attempted=False, status="failed", reason="exception",
                    error=f"{type(exc).__name__}: {exc}")
            run_verify_stage(
                stage_tracker,
                tools=self.tools,
                store=self.store,
                run_id=self.run_id,
                emit=self._safe_append,
                skip_replay=bool(budget.stop_reason),
            )
            stage_tracker.start("judge", {
                "enabled": bool(self.reviewer_provider is not None
                                and self.config.reviewer_enabled),
                "candidates": len(self.tools.findings),
            })
            self._run_reviewer(budget)
            stage_tracker.complete(
                "judge",
                status=("completed"
                        if self.reviewer_provider is not None
                        and self.config.reviewer_enabled
                        and not budget.stop_reason else "skipped"),
                details={
                    "findings": len(self.tools.findings),
                    "held_findings": len(self.tools.held_findings),
                },
            )
        finally:
            try:
                self.browser.close()
            finally:
                self._close_proxy()
        summary.llm_calls = budget.llm_calls
        summary.steps = budget.llm_calls
        summary.tool_calls = budget.tool_calls
        summary.per_role = {role: stats.to_dict() for role, stats in self._role_stats.items()}
        summary.input_tokens = sum(s.input_tokens for s in self._role_stats.values())
        summary.output_tokens = sum(s.output_tokens for s in self._role_stats.values())
        summary.usage_estimated = self._usage_estimated
        summary.findings = list(self.tools.findings)
        summary.held_findings = list(self.tools.held_findings)
        try:
            summary.frontier = self._frontier_view(limit=20)
            summary.frontier_open = bool(summary.frontier.get("open"))
            summary.universal_coverage = bool(
                summary.frontier.get("universal_coverage"))
        except Exception as exc:
            self.degrade.record("frontier_failed", "degrade",
                                f"{type(exc).__name__}: {exc}")
            summary.frontier = {"error": str(exc)}
        try:
            # No legitimate traffic is captured during a hunt by default, so
            # candidates report no_traffic; validate offline with
            # `lasr defensive-pack --traffic-file ...` before emitting rules.
            pack = build_defensive_pack(self.store, self.run_id,
                                        legitimate_traffic=[])
            summary.defensive = {"summary": pack["summary"],
                                 "candidates": len(pack["candidates"]),
                                 "rules_emitted": len(pack["rules"])}
        except Exception as exc:
            self.degrade.record("defensive_failed", "degrade",
                                f"{type(exc).__name__}: {exc}")
            summary.defensive = {"error": str(exc)}
        try:
            analysis = analyze_hunt(self.store, self.run_id)
            summary.coverage = analysis.summary
            self._safe_append("hunt.coverage", {
                "run_id": self.run_id, "summary": analysis.summary,
                "matrix": analysis.matrix.to_dict()})
        except Exception as exc:
            analysis = None
            self.degrade.record("coverage_failed", "degrade",
                                f"{type(exc).__name__}: {exc}")
        repair_provider = None if self._disk_pressure else self.repair_provider
        if self._disk_pressure and self.repair_provider is not None:
            self.degrade.record("disk_budget_exceeded", "skip_repair",
                                "delivery repair skipped under disk pressure")
        try:
            delivery, completeness, repair_info = finalize_delivery(
                self.store, self.run_id, summary, analysis=analysis,
                repair_provider=repair_provider,
                reserve_llm=budget.reserve_llm,
                on_call=lambda response, messages: self._record_aux_call(
                    "repair", repair_provider, response, messages))
        except Exception as exc:
            self.degrade.record("delivery_failed", "degrade",
                                f"{type(exc).__name__}: {exc}")
            delivery = {
                "run_id": self.run_id, "goal": config.goal,
                "target": config.target, "status": summary.status,
                "summary": summary.final_message or summary.status,
                "findings": [], "held_findings": [],
                "limitations": [str(exc)], "next_steps": [], "alerts": [],
                "usage": self.usage.summary()}
            completeness = {"passed": False, "errors": [str(exc)],
                            "warnings": [], "score": 0.0, "checks": 0}
            repair_info = {"attempted": False}
        if repair_info.get("attempted"):
            self._safe_append("hunt.delivery_repair", {
                "run_id": self.run_id, **repair_info})
        summary.delivery = delivery
        summary.delivery_completeness = completeness
        summary.proof_summary = delivery.get("proof_summary", {})
        summary.reviewer = delivery.get("reviewer", {})
        self._safe_append("hunt.delivery", {
            "run_id": self.run_id, "delivery": delivery,
            "completeness": completeness})
        draft_stage = run_draft_report_stage(
            stage_tracker,
            delivery=delivery,
            workspace=self.tools.workspace,
            run_id=self.run_id,
            emit=self._safe_append,
            credential_broker=getattr(self, "credential_broker", None),
            disk_pressure=self._disk_pressure,
        )
        summary.draft_report = dict(draft_stage.get("details") or {})
        summary.pipeline = stage_tracker.snapshot()
        disk_status = self._disk_event("end")
        usage = self.usage.summary()
        summary.usd = usage
        summary.cost_usd = usage["cost_usd"]
        summary.disk = disk_status.to_dict()
        summary.degraded = bool(self.degrade.events)
        summary.degradations = list(self.degrade.events)
        summary.provider_health = self._provider_health()
        summary.worker_models = list(self.worker_models)
        summary.runtime = self._runtime_summary()
        summary.elapsed_seconds = time.monotonic() - started
        self._write_status()
        self._safe_append("hunt.summary", summary.to_dict())
        if (getattr(self, "_owns_broker", False)
                and getattr(self, "credential_broker", None) is not None):
            try:
                self.credential_broker.close()
            except Exception:
                pass
        return summary
