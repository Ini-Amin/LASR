"""Typed runtime primitives for the P7 autonomous research loop.

The module stays pure and deterministic: the team engine wires the task
state machine into event checkpoints, applies the scoped budget book to
task, provider and engagement limits, and uses the capability registry and
disposable workspace helpers to keep consequential mutations behind the
policy gate.
"""
from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

TASK_STATES: tuple[str, ...] = (
    "pending", "running", "blocked", "done", "done_empty", "failed",
    "interrupted", "cancelled",
)

TASK_TRANSITIONS: dict[str, frozenset[str]] = {
    "pending": frozenset({"running", "blocked", "cancelled"}),
    "running": frozenset({
        "done", "done_empty", "blocked", "failed", "pending",
        "interrupted", "cancelled"}),
    "blocked": frozenset({"pending", "running", "cancelled"}),
    "interrupted": frozenset({"pending", "running", "cancelled"}),
    "failed": frozenset({"pending", "cancelled"}),
    "done": frozenset(),
    "done_empty": frozenset({"pending"}),
    "cancelled": frozenset(),
}


def validate_task_transition(current: str, target: str) -> str:
    """Return ``target`` when the transition is legal, else raise ValueError."""
    if current not in TASK_TRANSITIONS:
        raise ValueError(f"unknown task state: {current!r}")
    if target not in TASK_STATES:
        raise ValueError(f"unknown task state: {target!r}")
    if target not in TASK_TRANSITIONS[current]:
        raise ValueError(
            f"illegal task transition: {current!r} -> {target!r}")
    return target


def can_transition(current: str, target: str) -> bool:
    try:
        validate_task_transition(current, target)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class TaskCheckpoint:
    run_id: str
    intent_id: str
    title: str
    from_state: str
    to_state: str
    attempt: int = 0
    reason: str = ""
    facts_written: int = 0
    at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id, "intent_id": self.intent_id,
            "title": self.title, "from_state": self.from_state,
            "to_state": self.to_state, "attempt": self.attempt,
            "reason": self.reason[:500],
            "facts_written": self.facts_written, "at": self.at,
        }


class TaskStateTracker:
    """Validate state changes and emit immutable checkpoint records."""

    def __init__(self, run_id: str, emit: Callable[[str, dict[str, Any]], Any] | None = None,
                 clock: Callable[[], float] = time.time):
        self.run_id = run_id
        self.emit = emit
        self.clock = clock
        self._states: dict[str, str] = {}

    def checkpoint(self, intent_id: str, title: str, from_state: str,
                   to_state: str, *, attempt: int = 0, reason: str = "",
                   facts_written: int = 0) -> TaskCheckpoint:
        validate_task_transition(from_state, to_state)
        record = TaskCheckpoint(
            run_id=self.run_id, intent_id=intent_id, title=title,
            from_state=from_state, to_state=to_state, attempt=attempt,
            reason=reason, facts_written=facts_written, at=self.clock())
        self._states[intent_id] = to_state
        if self.emit is not None:
            self.emit("hunt.checkpoint", record.to_dict())
        return record

    def state(self, intent_id: str) -> str:
        return self._states.get(intent_id, "pending")


class ScopedBudgetExceeded(RuntimeError):
    def __init__(self, scope: str, limit: str, used: float, maximum: float):
        super().__init__(
            f"{scope} {limit} budget exceeded: {used} > {maximum}")
        self.scope = scope
        self.limit = limit
        self.used = used
        self.maximum = maximum


def _maybe_positive(value: Any, name: str, *, allow_zero: bool = False) -> float | None:
    if value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite non-negative number") from exc
    if not math.isfinite(number) or number < 0 or (number == 0 and not allow_zero):
        raise ValueError(f"{name} must be a finite positive number")
    return number


@dataclass(frozen=True)
class BudgetLimits:
    max_requests: float | None = None
    max_tokens: float | None = None
    max_seconds: float | None = None
    max_cost_usd: float | None = None

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any] | None, *,
                     scope: str = "budget") -> "BudgetLimits":
        raw = dict(raw or {})
        return cls(
            max_requests=_maybe_positive(
                raw.get("max_requests", raw.get("requests")), f"{scope}.max_requests"),
            max_tokens=_maybe_positive(
                raw.get("max_tokens", raw.get("tokens")), f"{scope}.max_tokens"),
            max_seconds=_maybe_positive(
                raw.get("max_seconds", raw.get("seconds")), f"{scope}.max_seconds"),
            max_cost_usd=_maybe_positive(
                raw.get("max_cost_usd", raw.get("cost_usd")), f"{scope}.max_cost_usd"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_requests": self.max_requests, "max_tokens": self.max_tokens,
            "max_seconds": self.max_seconds, "max_cost_usd": self.max_cost_usd,
        }

    def empty(self) -> bool:
        return all(value is None for value in (
            self.max_requests, self.max_tokens, self.max_seconds,
            self.max_cost_usd))


class ScopedBudget:
    """Thread-safe request/token/time/cost budget for one scope."""

    def __init__(self, scope: str, limits: BudgetLimits | None = None, *,
                 clock: Callable[[], float] = time.monotonic):
        self.scope = scope
        self.limits = limits or BudgetLimits()
        self.clock = clock
        self.started_at = float(clock())
        self.requests = 0.0
        self.tokens = 0.0
        self.cost_usd = 0.0
        self._lock = threading.Lock()

    def _elapsed_locked(self) -> float:
        return max(0.0, float(self.clock()) - self.started_at)

    def check(self) -> None:
        with self._lock:
            self._check_locked()

    def _check_locked(self) -> None:
        limits = self.limits
        if limits.max_seconds is not None:
            elapsed = self._elapsed_locked()
            if elapsed >= limits.max_seconds:
                raise ScopedBudgetExceeded(
                    self.scope, "seconds", round(elapsed, 3), limits.max_seconds)
        if limits.max_requests is not None and self.requests > limits.max_requests:
            raise ScopedBudgetExceeded(
                self.scope, "requests", self.requests, limits.max_requests)
        if limits.max_tokens is not None and self.tokens > limits.max_tokens:
            raise ScopedBudgetExceeded(
                self.scope, "tokens", self.tokens, limits.max_tokens)
        if limits.max_cost_usd is not None and self.cost_usd > limits.max_cost_usd:
            raise ScopedBudgetExceeded(
                self.scope, "cost_usd", self.cost_usd, limits.max_cost_usd)

    def reserve(self, *, requests: float = 0.0, tokens: float = 0.0,
                cost_usd: float = 0.0) -> None:
        if min(requests, tokens, cost_usd) < 0:
            raise ValueError("budget increments cannot be negative")
        with self._lock:
            self._check_locked()
            limits = self.limits
            if limits.max_requests is not None \
                    and self.requests + requests > limits.max_requests:
                raise ScopedBudgetExceeded(
                    self.scope, "requests", self.requests + requests,
                    limits.max_requests)
            if limits.max_tokens is not None \
                    and self.tokens + tokens > limits.max_tokens:
                raise ScopedBudgetExceeded(
                    self.scope, "tokens", self.tokens + tokens,
                    limits.max_tokens)
            if limits.max_cost_usd is not None \
                    and self.cost_usd + cost_usd > limits.max_cost_usd:
                raise ScopedBudgetExceeded(
                    self.scope, "cost_usd", self.cost_usd + cost_usd,
                    limits.max_cost_usd)
            self.requests += requests
            self.tokens += tokens
            self.cost_usd += cost_usd

    def record(self, *, tokens: float = 0.0, cost_usd: float = 0.0) -> None:
        if min(tokens, cost_usd) < 0:
            raise ValueError("budget increments cannot be negative")
        with self._lock:
            self.tokens += tokens
            self.cost_usd += cost_usd
            self._check_locked()

    def refund(self, *, requests: float = 0.0, tokens: float = 0.0,
               cost_usd: float = 0.0) -> None:
        if min(requests, tokens, cost_usd) < 0:
            raise ValueError("refunds cannot be negative")
        with self._lock:
            self.requests = max(0.0, self.requests - requests)
            self.tokens = max(0.0, self.tokens - tokens)
            self.cost_usd = max(0.0, self.cost_usd - cost_usd)

    def summary(self) -> dict[str, Any]:
        with self._lock:
            return {
                "scope": self.scope, "limits": self.limits.to_dict(),
                "requests": self.requests, "tokens": self.tokens,
                "cost_usd": round(self.cost_usd, 6),
                "elapsed_seconds": round(self._elapsed_locked(), 3),
            }


class ScopedBudgetBook:
    """Book of provider, task and engagement budgets."""

    def __init__(self, *, engagement: BudgetLimits | None = None,
                 providers: Mapping[str, Mapping[str, Any]] | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self.engagement = ScopedBudget("engagement", engagement, clock=clock)
        self.providers: dict[str, ScopedBudget] = {
            str(name): ScopedBudget(
                f"provider:{name}", BudgetLimits.from_mapping(
                    limits, scope=f"provider.{name}"), clock=clock)
            for name, limits in (providers or {}).items()
        }

    def reserve_provider(self, provider: str, *, requests: float = 1.0) -> None:
        budget = self.providers.get(provider)
        if budget is not None:
            budget.reserve(requests=requests)
        try:
            self.engagement.reserve(requests=requests)
        except ScopedBudgetExceeded:
            if budget is not None:
                budget.refund(requests=requests)
            raise

    def record_usage(self, provider: str, *, tokens: float = 0.0,
                     cost_usd: float = 0.0) -> None:
        exceeded: ScopedBudgetExceeded | None = None
        if tokens or cost_usd:
            try:
                self.engagement.record(tokens=tokens, cost_usd=cost_usd)
            except ScopedBudgetExceeded as exc:
                exceeded = exc
        budget = self.providers.get(provider)
        if budget is not None and (tokens or cost_usd):
            try:
                budget.record(tokens=tokens, cost_usd=cost_usd)
            except ScopedBudgetExceeded as exc:
                if exceeded is None:
                    exceeded = exc
        if exceeded is not None:
            raise exceeded

    def provider_summary(self, provider: str) -> dict[str, Any] | None:
        budget = self.providers.get(provider)
        return budget.summary() if budget is not None else None

    def summary(self) -> dict[str, Any]:
        return {
            "engagement": self.engagement.summary(),
            "providers": {name: budget.summary()
                          for name, budget in self.providers.items()},
        }


@dataclass
class TaskNode:
    id: str
    title: str
    depends_on: tuple[str, ...] = ()
    expected_value: float = 0.0
    estimated_cost: float = 0.0
    specialist: str = ""
    state: str = "pending"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "title": self.title,
            "depends_on": list(self.depends_on),
            "expected_value": self.expected_value,
            "estimated_cost": self.estimated_cost,
            "specialist": self.specialist, "state": self.state,
        }


class TaskDAG:
    """Dependency-checked, cost-aware task graph for planning decisions."""

    def __init__(self, nodes: list[TaskNode] | None = None):
        self.nodes: dict[str, TaskNode] = {}
        for node in nodes or []:
            self.add(node)

    def add(self, node: TaskNode) -> None:
        if not node.id:
            raise ValueError("task id is required")
        if node.id in self.nodes:
            raise ValueError(f"duplicate task id: {node.id}")
        if node.id in node.depends_on:
            raise ValueError(f"task {node.id} cannot depend on itself")
        known = set(self.nodes)
        missing = [dep for dep in node.depends_on if dep not in known]
        if missing:
            raise ValueError(
                f"task {node.id} has unknown dependencies: {missing}")
        graph = {key: set(value.depends_on) for key, value in self.nodes.items()}
        graph[node.id] = set(node.depends_on)
        if self._reaches(graph, node.id, node.id):
            raise ValueError(f"task {node.id} would create a dependency cycle")
        self.nodes[node.id] = node

    @staticmethod
    def _reaches(graph: dict[str, set[str]], start: str, target: str) -> bool:
        seen: set[str] = set()
        stack = list(graph.get(start, ()))
        while stack:
            node = stack.pop()
            if node == target:
                return True
            if node not in seen:
                seen.add(node)
                stack.extend(graph.get(node, ()))
        return False

    def topological_order(self) -> list[str]:
        order: list[str] = []
        temp: set[str] = set()
        done: set[str] = set()

        def visit(node_id: str) -> None:
            if node_id in done:
                return
            if node_id in temp:
                raise ValueError("dependency cycle detected")
            temp.add(node_id)
            for dep in self.nodes[node_id].depends_on:
                if dep in self.nodes:
                    visit(dep)
            temp.discard(node_id)
            done.add(node_id)
            order.append(node_id)

        for node_id in self.nodes:
            visit(node_id)
        return order

    def next_ready(self) -> list[TaskNode]:
        return [
            self.nodes[node_id] for node_id in self.topological_order()
            if self.nodes[node_id].state == "pending"
            and all(self.nodes[dep].state == "done"
                    for dep in self.nodes[node_id].depends_on
                    if dep in self.nodes)
        ]

    @staticmethod
    def worth_running(node: TaskNode, *, min_margin: float = 0.0) -> bool:
        """Cost-aware gate: skip work whose expected value barely beats cost."""
        if node.estimated_cost < 0:
            raise ValueError("estimated_cost cannot be negative")
        return node.expected_value - node.estimated_cost > min_margin


@dataclass(frozen=True)
class CapabilitySpec:
    name: str
    description: str
    read_only: bool = True
    requires_policy: bool = True
    tool: str = ""
    handler: Callable[..., Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "description": self.description,
            "read_only": self.read_only,
            "requires_policy": self.requires_policy,
            "tool": self.tool or self.name,
            "has_handler": self.handler is not None,
        }


class CapabilityRegistry:
    """Typed capability catalog that routes every call through one executor."""

    def __init__(self, executor: Any):
        self.executor = executor
        self._specs: dict[str, CapabilitySpec] = {}
        self._lock = threading.RLock()

    def register(self, spec: CapabilitySpec) -> None:
        if not spec.name:
            raise ValueError("capability name is required")
        with self._lock:
            existing = self._specs.get(spec.name)
            if existing is not None:
                if existing == spec:
                    return
                raise ValueError(f"duplicate capability: {spec.name}")
            if spec.handler is not None and not spec.requires_policy:
                raise ValueError(
                    "consequential capability handlers must pass policy enforcement")
            self._specs[spec.name] = spec

    def get(self, name: str) -> CapabilitySpec:
        with self._lock:
            try:
                return self._specs[name]
            except KeyError as exc:
                raise KeyError(f"unknown capability: {name}") from exc

    def names(self) -> list[str]:
        with self._lock:
            return sorted(self._specs)

    def describe(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._specs[name].to_dict() for name in sorted(self._specs)]

    def invoke(self, name: str, arguments: Mapping[str, Any] | None = None, *,
               context: Mapping[str, Any] | None = None) -> Any:
        spec = self.get(name)
        payload = dict(arguments or {})
        call_context = dict(context or {})
        if spec.handler is not None:
            gate = getattr(self.executor, "gate", None)
            if spec.requires_policy and gate is not None and hasattr(gate, "check"):
                decision = gate.check(spec.tool or name, payload, call_context)
                if hasattr(gate, "record"):
                    gate.record(decision, call_context)
                if not decision.allowed:
                    return {
                        "error": decision.error or "gate_denied",
                        "tool": spec.tool or name,
                        "reason": decision.reason,
                        "message": decision.message or decision.reason,
                    }
            return spec.handler(payload, call_context)
        return self.executor.execute(
            spec.tool or name, payload, call_context)


class PatchValidationError(ValueError):
    pass


def _reject_symlink_components(raw: str, root: Path) -> None:
    rel = Path(raw)
    if rel.is_absolute() or ".." in rel.parts:
        raise PatchValidationError(f"patch path escapes workspace: {raw!r}")
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise PatchValidationError(f"patch path is a symlink: {raw!r}")


def _safe_relative_path(raw: str, workspace: Path) -> Path:
    _reject_symlink_components(raw, workspace)
    candidate = (workspace / raw).resolve()
    try:
        candidate.relative_to(workspace)
    except ValueError as exc:
        raise PatchValidationError(
            f"patch path escapes workspace: {raw!r}") from exc
    if candidate.is_symlink():
        raise PatchValidationError(f"patch path is a symlink: {raw!r}")
    return candidate


def validate_patch(patch_text: str, workspace: str | Path, *,
                   apply: bool = False) -> dict[str, Any]:
    """Validate a unified diff before touching a disposable workspace.

    Only relative paths inside ``workspace`` are accepted, symlink targets
    are refused, and applying is opt-in. Validation never executes a patch.
    """
    if not isinstance(patch_text, str) or not patch_text.strip():
        raise PatchValidationError("patch text is required")
    root = Path(workspace).resolve()
    root.mkdir(parents=True, exist_ok=True)
    touched: list[str] = []
    hunks = 0
    lines = patch_text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        if line.startswith("--- ") and index + 1 < len(lines) \
                and lines[index + 1].startswith("+++ "):
            for hdr_line in (line, lines[index + 1]):
                raw = hdr_line[4:].strip().split("\t", 1)[0]
                if raw == "/dev/null":
                    continue
                if raw.startswith(("a/", "b/")):
                    raw = raw[2:]
                if not raw or raw.startswith("/") or ".." in Path(raw).parts:
                    raise PatchValidationError(
                        f"patch path must be relative and contained: {raw!r}")
                _safe_relative_path(raw, root)
                if raw not in touched:
                    touched.append(raw)
            index += 2
            while index < len(lines):
                hline = lines[index]
                if hline.startswith("@@"):
                    hunks += 1
                    index += 1
                    # Parse hunk counts to distinguish removed "-- " lines from "--- " file headers.
                    old_rem = 1
                    new_rem = 1
                    parts = hline.split("@@")[1].strip().split() if "@@" in hline[2:] else []
                    for part in parts:
                        if part.startswith("-"):
                            _, _, cnt = part[1:].partition(",")
                            old_rem = int(cnt) if cnt else 1
                        elif part.startswith("+"):
                            _, _, cnt = part[1:].partition(",")
                            new_rem = int(cnt) if cnt else 1
                    while index < len(lines) and (old_rem > 0 or new_rem > 0):
                        body_line = lines[index]
                        prefix = body_line[:1]
                        if prefix == " ":
                            old_rem -= 1
                            new_rem -= 1
                            index += 1
                        elif prefix == "-":
                            old_rem -= 1
                            index += 1
                        elif prefix == "+":
                            new_rem -= 1
                            index += 1
                        else:
                            break
                    continue
                if hline.startswith("--- "):
                    break
                index += 1
            continue
        if line.startswith("+++ ") or line.startswith("--- "):
            raw = line[4:].strip().split("\t", 1)[0]
            if raw != "/dev/null":
                if raw.startswith(("a/", "b/")):
                    raw = raw[2:]
                if not raw or raw.startswith("/") or ".." in Path(raw).parts:
                    raise PatchValidationError(
                        f"patch path must be relative and contained: {raw!r}")
                _safe_relative_path(raw, root)
                if raw not in touched:
                    touched.append(raw)
        elif line.startswith("@@"):
            hunks += 1
        index += 1
    if not touched or hunks == 0:
        raise PatchValidationError("patch has no file paths or hunks")
    if apply:
        _apply_simple_unified_diff(patch_text, root)
    return {"files": touched, "hunks": hunks, "applied": bool(apply),
            "workspace": str(root)}


def _apply_simple_unified_diff(patch_text: str, root: Path) -> None:
    """Apply only exact-context hunks atomically; refuse drift instead of guessing."""
    lines = patch_text.splitlines()
    index = 0
    staged_writes: list[tuple[Path, str | None]] = []
    while index < len(lines):
        if not lines[index].startswith("--- "):
            index += 1
            continue
        if index + 1 >= len(lines) or not lines[index + 1].startswith("+++ "):
            raise PatchValidationError("malformed patch file header")
        old_path = lines[index][4:].strip().split("\t", 1)[0]
        new_path = lines[index + 1][4:].strip().split("\t", 1)[0]
        for prefix in ("a/", "b/"):
            if old_path.startswith(prefix):
                old_path = old_path[len(prefix):]
            if new_path.startswith(prefix):
                new_path = new_path[len(prefix):]
        is_delete = new_path == "/dev/null"
        target_raw = old_path if is_delete else new_path
        if target_raw == "/dev/null":
            raise PatchValidationError("cannot delete and create at once")
        target = _safe_relative_path(target_raw, root)
        index += 2
        hunks: list[tuple[int | None, list[str]]] = []
        while index < len(lines) and not lines[index].startswith("--- "):
            if not lines[index].startswith("@@"):
                index += 1
                continue
            hdr = lines[index]
            old_start: int | None = None
            old_rem = 1
            new_rem = 1
            inner = hdr[2:].split("@@", 1)[0].strip() if "@@" in hdr[2:] else ""
            for part in inner.split():
                if part.startswith("-"):
                    start_s, _, cnt_s = part[1:].partition(",")
                    old_start = max(0, int(start_s) - 1) if start_s.isdigit() else None
                    old_rem = int(cnt_s) if cnt_s.isdigit() else 1
                elif part.startswith("+"):
                    _, _, cnt_s = part[1:].partition(",")
                    new_rem = int(cnt_s) if cnt_s.isdigit() else 1
            index += 1
            current: list[str] = []
            while index < len(lines) and (old_rem > 0 or new_rem > 0):
                bline = lines[index]
                ch = bline[:1]
                if ch == " ":
                    current.append(bline)
                    old_rem -= 1
                    new_rem -= 1
                    index += 1
                elif ch == "-":
                    current.append(bline)
                    old_rem -= 1
                    index += 1
                elif ch == "+":
                    current.append(bline)
                    new_rem -= 1
                    index += 1
                else:
                    break
            if current:
                hunks.append((old_start, current))
        if not hunks:
            raise PatchValidationError(f"no hunks for {target_raw}")
        source = (target.read_text(encoding="utf-8").splitlines()
                  if target.exists() else [])
        result = list(source)
        offset = 0
        for hinted_start, hunk in hunks:
            old_lines = [line[1:] for line in hunk if line[:1] in {" ", "-"}]
            new_lines = [line[1:] for line in hunk if line[:1] in {" ", "+"}]
            if not old_lines:
                result.extend(new_lines)
                continue
            search_from = max(0, hinted_start + offset) if hinted_start is not None else max(0, offset)
            start = None
            if search_from <= len(result) and result[search_from:search_from + len(old_lines)] == old_lines:
                start = search_from
            else:
                try:
                    start = result.index(old_lines[0], max(0, offset))
                except ValueError as exc:
                    raise PatchValidationError(
                        f"patch context drift in {target_raw}") from exc
                if result[start:start + len(old_lines)] != old_lines:
                    raise PatchValidationError(
                        f"patch context drift in {target_raw}")
            result[start:start + len(old_lines)] = new_lines
            offset += len(new_lines) - len(old_lines)
        staged_writes.append((target, None if (is_delete and not result) else "\n".join(result) + "\n"))
    for target, content in staged_writes:
        if content is None:
            if target.exists():
                target.unlink()
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")


class DisposableWorkspace:
    """A dedicated write directory created only after explicit authorization."""

    def __init__(self, root: str | Path, *, authorized: bool):
        if not authorized:
            raise PermissionError(
                "disposable write workspace requires explicit authorization")
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.root = self.root.resolve()

    def write_text(self, relative: str, content: str) -> Path:
        if not relative or relative.startswith("/"):
            raise PatchValidationError("workspace path must be relative")
        target = _safe_relative_path(relative, self.root)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return target

    def apply_patch(self, patch_text: str) -> dict[str, Any]:
        return validate_patch(patch_text, self.root, apply=True)

    def to_dict(self) -> dict[str, Any]:
        return {"root": str(self.root), "authorized": True}


def duplicate_action_key(tool: str, arguments: Mapping[str, Any]) -> str:
    """Canonical key for deterministic duplicate-action suppression."""
    import json
    return tool + "\x00" + json.dumps(
        dict(arguments or {}), sort_keys=True, separators=(",", ":"),
        default=str)

# Tools whose repeated identical calls within a run are safe to replay from
# the in-memory cache instead of re-executing side effects.
DEDUPLICABLE_TOOLS: frozenset[str] = frozenset({
    "read_file", "search_trace", "trace_search", "search_packs", "read_pack",
})


class DuplicateActionCache:
    """Bounded per-run cache for exact duplicate pure read actions."""

    def __init__(self, max_entries: int = 256):
        self.max_entries = max(1, int(max_entries))
        self._items: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self.suppressed = 0
        self._last_event_seq: int | None = None

    def invalidate_tool(self, tool: str) -> int:
        prefix = str(tool) + "\x00"
        with self._lock:
            keys = [key for key in self._items if key.startswith(prefix)]
            for key in keys:
                del self._items[key]
            return len(keys)

    def invalidate_search_trace_if_event_seq_changed(self, event_seq: int) -> int:
        event_seq = int(event_seq)
        with self._lock:
            previous = self._last_event_seq
            self._last_event_seq = event_seq
            if previous is None or previous == event_seq:
                return 0
            keys = [key for key in self._items
                    if key.startswith("search_trace\x00")
                    or key.startswith("trace_search\x00")]
            for key in keys:
                del self._items[key]
            return len(keys)

    def note_search_trace_event_position(self, event_seq: int) -> None:
        with self._lock:
            self._last_event_seq = int(event_seq)

    def lookup(self, tool: str, arguments: Mapping[str, Any]) -> dict[str, Any] | None:
        if tool not in DEDUPLICABLE_TOOLS:
            return None
        key = duplicate_action_key(tool, arguments)
        with self._lock:
            cached = self._items.get(key)
            if cached is None:
                return None
            self.suppressed += 1
            copy = dict(cached)
            copy["duplicate_suppressed"] = True
            return copy

    def remember(self, tool: str, arguments: Mapping[str, Any],
                 result: Mapping[str, Any]) -> None:
        if tool not in DEDUPLICABLE_TOOLS or result.get("error"):
            return
        key = duplicate_action_key(tool, arguments)
        with self._lock:
            if len(self._items) >= self.max_entries and key not in self._items:
                first = next(iter(self._items))
                del self._items[first]
            self._items[key] = dict(result)
