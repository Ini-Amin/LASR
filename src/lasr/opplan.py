"""Dependency-aware OPPLAN DAG.

Nodes are explicit tasks with optional dependencies, retry budgets, and
recorded outcomes. Validation rejects duplicate ids, unknown dependencies,
and cycles before execution. Failed nodes block their dependents.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

OPPLAN_SCHEMA_VERSION = 1
_STATUSES = ("pending", "running", "done", "failed", "blocked")


class PlanError(ValueError):
    """The OPPLAN is malformed or a state transition is invalid."""


@dataclass
class PlanNode:
    id: str
    title: str = ""
    tool: str = ""
    args: dict[str, Any] = field(default_factory=dict)
    depends_on: list[str] = field(default_factory=list)
    max_attempts: int = 1
    description: str = ""
    status: str = "pending"
    attempts: int = 0
    result: Any = None
    error: str = ""
    history: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "tool": self.tool,
            "args": self.args,
            "depends_on": list(self.depends_on),
            "max_attempts": self.max_attempts,
            "description": self.description,
            "status": self.status,
            "attempts": self.attempts,
            "result": self.result,
            "error": self.error,
            "history": list(self.history),
        }


class OPPlan:
    def __init__(self, nodes: list[dict[str, Any]], *, title: str = "",
                 schema_version: int = OPPLAN_SCHEMA_VERSION):
        if schema_version != OPPLAN_SCHEMA_VERSION:
            raise PlanError(
                f"unsupported OPPLAN schema_version: {schema_version!r}")
        if not isinstance(nodes, list):
            raise PlanError("nodes must be a list")
        self.schema_version = schema_version
        self.title = str(title or "")
        self._order: list[str] = []
        self._nodes: dict[str, PlanNode] = {}
        for index, raw in enumerate(nodes):
            if not isinstance(raw, dict):
                raise PlanError(f"node #{index} must be an object")
            node_id = str(raw.get("id") or "").strip()
            if not node_id:
                raise PlanError(f"node #{index} is missing an id")
            if node_id in self._nodes:
                raise PlanError(f"duplicate node id: {node_id!r}")
            deps_raw = raw.get("depends_on") or []
            if isinstance(deps_raw, str):
                deps_raw = [deps_raw]
            if not isinstance(deps_raw, list):
                raise PlanError(f"node {node_id!r} depends_on must be a list")
            deps = [str(dep).strip() for dep in deps_raw if str(dep).strip()]
            if len(set(deps)) != len(deps):
                raise PlanError(
                    f"node {node_id!r} has duplicate dependencies")
            max_attempts = raw.get("max_attempts", 1)
            if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) \
                    or max_attempts < 1:
                raise PlanError(
                    f"node {node_id!r} max_attempts must be a positive integer")
            args = raw.get("args") or {}
            if not isinstance(args, dict):
                raise PlanError(f"node {node_id!r} args must be an object")
            node = PlanNode(
                id=node_id,
                title=str(raw.get("title") or node_id),
                tool=str(raw.get("tool") or ""),
                args=dict(args),
                depends_on=deps,
                max_attempts=max_attempts,
                description=str(raw.get("description") or ""))
            self._nodes[node_id] = node
            self._order.append(node_id)
        for node in self._nodes.values():
            for dep in node.depends_on:
                if dep not in self._nodes:
                    raise PlanError(
                        f"node {node.id!r} has unknown dependency {dep!r}")
        self._check_cycles()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "OPPlan":
        if not isinstance(data, dict):
            raise PlanError("OPPLAN must be a JSON object")
        if data.get("schema_version") != OPPLAN_SCHEMA_VERSION:
            raise PlanError(
                f"unsupported OPPLAN schema_version: {data.get('schema_version')!r}")
        raw_nodes = data.get("nodes")
        if not isinstance(raw_nodes, list):
            raise PlanError("nodes must be a list")
        return cls(raw_nodes, title=str(data.get("title") or ""),
                   schema_version=OPPLAN_SCHEMA_VERSION)

    def _check_cycles(self) -> None:
        state: dict[str, int] = {}

        def visit(node_id: str, trail: list[str]) -> None:
            marker = state.get(node_id, 0)
            if marker == 1:
                cycle = " -> ".join([*trail[trail.index(node_id):], node_id]) \
                    if node_id in trail else node_id
                raise PlanError(f"OPPLAN cycle detected: {cycle}")
            if marker == 2:
                return
            state[node_id] = 1
            for dep in self._nodes[node_id].depends_on:
                visit(dep, [*trail, node_id])
            state[node_id] = 2

        for node_id in self._order:
            if state.get(node_id, 0) == 0:
                visit(node_id, [])

    def _get(self, node_id: str) -> PlanNode:
        if node_id not in self._nodes:
            raise PlanError(f"unknown node id: {node_id!r}")
        return self._nodes[node_id]

    def status(self, node_id: str) -> str:
        return self._get(node_id).status

    def node(self, node_id: str) -> PlanNode:
        return self._get(node_id)

    def nodes(self) -> list[PlanNode]:
        return [self._nodes[node_id] for node_id in self._order]

    def ready(self) -> list[str]:
        ready: list[str] = []
        for node_id in self._order:
            node = self._nodes[node_id]
            if node.status != "pending":
                continue
            if all(self._nodes[dep].status == "done"
                   for dep in node.depends_on):
                ready.append(node_id)
        return ready

    def start(self, node_id: str) -> PlanNode:
        node = self._get(node_id)
        if node.status not in {"pending"}:
            raise PlanError(
                f"node {node_id!r} is not ready (status={node.status})")
        if node_id not in self.ready():
            raise PlanError(
                f"node {node_id!r} is not ready: dependencies are incomplete")
        if node.attempts >= node.max_attempts:
            raise PlanError(f"node {node_id!r} exhausted max_attempts")
        node.status = "running"
        node.attempts += 1
        node.error = ""
        node.history.append({"event": "started", "attempt": node.attempts})
        return node

    def complete(self, node_id: str, result: Any = None) -> PlanNode:
        node = self._get(node_id)
        if node.status != "running":
            raise PlanError(
                f"node {node_id!r} is not running (status={node.status})")
        node.status = "done"
        node.result = result
        node.history.append({"event": "done", "attempt": node.attempts})
        self._refresh_blocked()
        return node

    def fail(self, node_id: str, reason: str = "") -> PlanNode:
        node = self._get(node_id)
        if node.status != "running":
            raise PlanError(
                f"node {node_id!r} is not running (status={node.status})")
        node.error = str(reason or "")
        node.history.append({
            "event": "failed", "attempt": node.attempts,
            "retryable": node.attempts < node.max_attempts,
            "reason": node.error})
        if node.attempts < node.max_attempts:
            node.status = "pending"
        else:
            node.status = "failed"
            self._refresh_blocked()
        return node

    def _refresh_blocked(self) -> None:
        changed = True
        while changed:
            changed = False
            for node_id in self._order:
                node = self._nodes[node_id]
                if node.status != "pending":
                    continue
                if any(self._nodes[dep].status in {"failed", "blocked"}
                       for dep in node.depends_on):
                    node.status = "blocked"
                    node.history.append({
                        "event": "blocked",
                        "reason": "dependency failed or blocked"})
                    changed = True

    def run_all(self, executor: Callable[[PlanNode], Any]) -> dict[str, Any]:
        """Run ready nodes until none remain; failures block dependents."""
        guard = 0
        max_iterations = sum(node.max_attempts for node in self._nodes.values()) + 1
        while True:
            ready = self.ready()
            if not ready:
                break
            guard += 1
            if guard > max_iterations * max(1, len(self._order)) + 1:
                raise PlanError("OPPLAN run_all exceeded iteration guard")
            node_id = ready[0]
            node = self.start(node_id)
            try:
                result = executor(node)
            except Exception as exc:
                self.fail(node_id, f"{type(exc).__name__}: {exc}")
            else:
                self.complete(node_id, result)
        return self.summary()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "title": self.title,
            "nodes": [self._nodes[node_id].to_dict()
                      for node_id in self._order],
            **self.summary(),
        }

    def summary(self) -> dict[str, Any]:
        counts = {status: 0 for status in _STATUSES}
        for node in self._nodes.values():
            counts[node.status] += 1
        return {
            "counts": counts,
            "ready": self.ready(),
            "failed": [node_id for node_id in self._order
                       if self._nodes[node_id].status == "failed"],
            "blocked": [node_id for node_id in self._order
                        if self._nodes[node_id].status == "blocked"],
        }
