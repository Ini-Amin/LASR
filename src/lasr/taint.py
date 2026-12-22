"""Monotonic taint labels for untrusted target content and evidence.

Taint is deliberately coarse and append-only: a label records where untrusted
content came from (origin tool), why it was marked (deception signal, honeypot,
target install suggestion), a confidence, and the evidence blob it affects.
Labels are never removed; evidence that is tainted-only stays held until an
independent untainted observation corroborates it.
"""
from __future__ import annotations

import ast
import copy
import json
import uuid
from typing import Any, Protocol

from .codegraph import (TAINT_SINK_PATTERNS, TAINT_SOURCE_PATTERNS,
                        extract_taint_hints)


class TaintTracker:
    def __init__(self, store: Any, run_id: str):
        self.store = store
        self.run_id = run_id

    def _events(self) -> list[dict[str, Any]]:
        if hasattr(self.store, "events_by_type"):
            return [dict(event.payload or {})
                    for event in self.store.events_by_type("taint.marked")]
        lock = getattr(self.store, "_lock", None)
        if lock is not None:
            with lock:
                rows = self.store._db.execute(
                    "SELECT * FROM events WHERE event_type='taint.marked' "
                    "ORDER BY seq").fetchall()
        else:
            rows = self.store._db.execute(
                "SELECT * FROM events WHERE event_type='taint.marked' "
                "ORDER BY seq").fetchall()
        decode = getattr(self.store, "decode_event_row", None)
        if decode is not None:
            return [decode(row) for row in rows]
        return [json.loads(row[0] if isinstance(row, (tuple, list))
                           else row["payload_json"]) for row in rows]

    def mark(self, *, origin: str, reason: str, confidence: float = 0.5,
             source_sha256: str = "", source_event_id: str | None = None,
             intent_id: str | None = None, role: str | None = None,
             detail: str = "") -> dict[str, Any]:
        label = {
            "taint_id": uuid.uuid4().hex[:12],
            "run_id": self.run_id,
            "origin": str(origin or "unknown"),
            "reason": str(reason or "untrusted"),
            "confidence": round(float(confidence), 3),
            "source_sha256": str(source_sha256 or ""),
            "source_event_id": source_event_id,
            "intent_id": intent_id,
            "role": role,
            "detail": str(detail or "")[:500],
        }
        self.store.append("taint.marked", label)
        return label

    def labels(self) -> list[dict[str, Any]]:
        return [item for item in self._events()
                if item.get("run_id") == self.run_id]

    def active(self, *, intent_id: str | None = None) -> list[dict[str, Any]]:
        labels = self.labels()
        if intent_id is None:
            return labels
        return [item for item in labels
                if item.get("intent_id") in (None, "", intent_id)]

    def for_evidence(self, evidence_sha256: str) -> list[dict[str, Any]]:
        if not evidence_sha256:
            return []
        return [item for item in self.labels()
                if item.get("source_sha256") == evidence_sha256]

    def is_evidence_tainted(self, evidence_sha256: str) -> bool:
        return bool(self.for_evidence(evidence_sha256))


class TaintAdapter(Protocol):
    """Isolated analyzer interface returning heuristic finding dictionaries."""

    name: str

    def analyze(self, source: bytes, language: str,
                path: str = "") -> tuple[dict[str, Any], ...] | list[dict[str, Any]]: ...


class HeuristicTaintAdapter:
    """Adapter over lexical CodeGraph taint hints; never a flow proof."""

    name = "heuristic-taint"

    def analyze(self, source: bytes, language: str,
                path: str = "") -> tuple[dict[str, Any], ...]:
        results: list[dict[str, Any]] = []
        for hint in extract_taint_hints(source, language, path=path):
            record = hint.to_dict()
            record["adapter"] = self.name
            record["label"] = "heuristic, not proof"
            results.append(record)
        return tuple(results)


def _unparse(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:
        return ""


class _BlankStringConstants(ast.NodeTransformer):
    """Replace string literals so regex scans never match quoted prose."""

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        if isinstance(node.value, str):
            return ast.copy_location(ast.Constant(value=""), node)
        return node


def _unparse_without_strings(node: ast.AST) -> str:
    try:
        blanked = _BlankStringConstants().visit(copy.deepcopy(node))
        ast.fix_missing_locations(blanked)
        return ast.unparse(blanked)
    except Exception:
        return _unparse(node)


def _expr_has_source(node: ast.AST) -> bool:
    text = _unparse_without_strings(node)
    return any(pattern.search(text) for pattern in TAINT_SOURCE_PATTERNS)


def _expr_uses_tainted(node: ast.AST, tainted: set[str]) -> bool:
    if not tainted:
        return False
    return any(isinstance(child, ast.Name) and child.id in tainted
               for child in ast.walk(node))


def _call_sink_name(call: ast.Call) -> str:
    """Match sink patterns against the callable, never the arguments.

    The callable text is suffixed with ``(`` so patterns that require an
    invocation still match, while prose inside string arguments cannot
    produce a false sink (``logger.info("avoid eval(x)", value)``).
    """
    probe = _unparse_without_strings(call.func) + "("
    for pattern in TAINT_SINK_PATTERNS:
        if pattern.search(probe):
            return _unparse(call.func) or "call"
    for keyword in call.keywords:
        if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) \
                and keyword.value.value is True:
            return _unparse(call.func) or "call"
    return ""


def _target_base_names(node: ast.AST) -> list[ast.Name]:
    """Root names assigned through subscripts/attributes, never indices."""
    while isinstance(node, (ast.Subscript, ast.Attribute)):
        node = node.value
    return [node] if isinstance(node, ast.Name) else []


class PythonDataFlowAdapter:
    """Conservative stdlib AST intra-procedural source-to-sink propagation.

    Findings are heuristic, not proof: only assignment-name flow inside one
    function scope is tracked, control flow is merged conservatively, and no
    code is executed or fetched.
    """

    name = "python-dataflow-ast"

    def analyze(self, source: bytes, language: str,
                path: str = "") -> tuple[dict[str, Any], ...]:
        if language != "python":
            return ()
        try:
            tree = ast.parse(source.decode("utf-8", errors="replace"),
                             filename=path or "<memory>")
        except (SyntaxError, ValueError):
            return ()
        findings: list[dict[str, Any]] = []
        seen: set[tuple[int, int, str]] = set()
        self._analyze_scope(tree.body, (), path, findings, seen)
        findings.sort(key=lambda item: (
            item["line"], item["column"], item["sink"]))
        return tuple(findings)

    def _analyze_scope(self, statements: list[ast.stmt], prefix: tuple[str, ...],
                       path: str, findings: list[dict[str, Any]],
                       seen: set[tuple[int, int, str]]) -> None:
        tainted: set[str] = set()
        self._process_block(statements, tainted, prefix, path, findings, seen)

    def _process_block(self, statements: list[ast.stmt], tainted: set[str],
                       prefix: tuple[str, ...], path: str,
                       findings: list[dict[str, Any]],
                       seen: set[tuple[int, int, str]]) -> None:
        for statement in statements:
            self._process_statement(statement, tainted, prefix, path,
                                    findings, seen)

    def _scan_expression(self, node: ast.AST | None, tainted: set[str],
                         prefix: tuple[str, ...], path: str,
                         findings: list[dict[str, Any]],
                         seen: set[tuple[int, int, str]]) -> None:
        if node is None:
            return
        # Walrus assignments inside an expression taint their target for the
        # rest of the scope, even though they are not statements.
        for child in ast.walk(node):
            if isinstance(child, ast.NamedExpr) and (
                    _expr_has_source(child.value)
                    or _expr_uses_tainted(child.value, tainted)):
                for name in self._assign_targets(child):
                    tainted.add(name.id)
        for child in ast.walk(node):
            if not isinstance(child, ast.Call):
                continue
            sink_name = _call_sink_name(child)
            if not sink_name:
                continue
            arguments = list(child.args) + [
                keyword.value for keyword in child.keywords]
            direct_source = any(_expr_has_source(argument)
                                for argument in arguments)
            tracked_flow = any(_expr_uses_tainted(argument, tainted)
                               for argument in arguments)
            if not direct_source and not tracked_flow:
                continue
            key = (child.lineno, child.col_offset + 1, sink_name)
            if key in seen:
                continue
            seen.add(key)
            flow_vars: set[str] = set()
            for argument in arguments:
                for name in ast.walk(argument):
                    if isinstance(name, ast.Name) and name.id in tainted:
                        flow_vars.add(name.id)
            confidence = "medium" if tracked_flow else "low"
            owner = ".".join(prefix) if prefix else None
            findings.append({
                "kind": "dataflow",
                "name": sink_name,
                "sink": sink_name,
                "adapter": self.name,
                "path": path,
                "language": "python",
                "line": child.lineno,
                "column": child.col_offset + 1,
                "owner_qualified_name": owner,
                "sink_arguments": [_unparse(argument) for argument in arguments],
                "tainted_variables": sorted(flow_vars),
                "heuristic": True,
                "confidence": confidence,
                "label": "heuristic, not proof",
                "reason": ("conservative intra-procedural ast propagation; "
                           "heuristic, not proof"),
            })

    @staticmethod
    def _assign_targets(statement: ast.AST) -> list[ast.Name]:
        targets: list[ast.AST] = []
        if isinstance(statement, ast.Assign):
            targets = list(statement.targets)
        elif isinstance(statement, (ast.AnnAssign, ast.AugAssign,
                                    ast.NamedExpr)):
            targets = [statement.target]
        names: list[ast.Name] = []

        def collect(target: ast.AST) -> None:
            if isinstance(target, ast.Name):
                names.append(target)
            elif isinstance(target, (ast.Tuple, ast.List)):
                for element in target.elts:
                    collect(element)
            elif isinstance(target, ast.Starred):
                collect(target.value)
            elif isinstance(target, (ast.Subscript, ast.Attribute)):
                names.extend(_target_base_names(target))

        for target in targets:
            collect(target)
        return names

    def _statement_value(self, statement: ast.AST) -> ast.AST | None:
        if isinstance(statement, (ast.Assign, ast.AnnAssign,
                                  ast.AugAssign, ast.NamedExpr)):
            return statement.value
        return None

    def _process_statement(self, statement: ast.stmt, tainted: set[str],
                           prefix: tuple[str, ...], path: str,
                           findings: list[dict[str, Any]],
                           seen: set[tuple[int, int, str]]) -> None:
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._analyze_scope(statement.body, (*prefix, statement.name),
                                path, findings, seen)
            return
        if isinstance(statement, ast.ClassDef):
            self._analyze_scope(statement.body, (*prefix, statement.name),
                                path, findings, seen)
            return
        if isinstance(statement, ast.If):
            self._scan_expression(statement.test, tainted, prefix, path,
                                  findings, seen)
            before = set(tainted)
            body = set(before)
            orelse = set(before)
            self._process_block(statement.body, body, prefix, path,
                                findings, seen)
            self._process_block(statement.orelse, orelse, prefix, path,
                                findings, seen)
            tainted.clear()
            tainted.update(body | orelse)
            return
        if isinstance(statement, (ast.For, ast.AsyncFor)):
            self._scan_expression(statement.iter, tainted, prefix, path,
                                  findings, seen)
            # Loop targets inherit taint only from a tainted iterable; a
            # constant tuple of table names stays clean.
            iter_tainted = (_expr_has_source(statement.iter)
                            or _expr_uses_tainted(statement.iter, tainted))
            loop_names = [node for node in ast.walk(statement.target)
                          if isinstance(node, ast.Name)]
            for name in loop_names:
                if iter_tainted:
                    tainted.add(name.id)
                else:
                    tainted.discard(name.id)
            body = set(tainted)
            self._process_block(statement.body, body, prefix, path,
                                findings, seen)
            tainted.update(body)
            self._process_block(statement.orelse, tainted, prefix, path,
                                findings, seen)
            return
        if isinstance(statement, ast.While):
            self._scan_expression(statement.test, tainted, prefix, path,
                                  findings, seen)
            body = set(tainted)
            self._process_block(statement.body, body, prefix, path,
                                findings, seen)
            tainted.update(body)
            self._process_block(statement.orelse, tainted, prefix, path,
                                findings, seen)
            return
        if isinstance(statement, (ast.With, ast.AsyncWith)):
            for item in statement.items:
                self._scan_expression(item.context_expr, tainted, prefix, path,
                                      findings, seen)
                if item.optional_vars is not None and (
                        _expr_has_source(item.context_expr)
                        or _expr_uses_tainted(item.context_expr, tainted)):
                    for target in ast.walk(item.optional_vars):
                        if isinstance(target, ast.Name):
                            tainted.add(target.id)
            self._process_block(statement.body, tainted, prefix, path,
                                findings, seen)
            return
        if isinstance(statement, ast.Try):
            body = set(tainted)
            self._process_block(statement.body, body, prefix, path,
                                findings, seen)
            handler_taint = set(tainted) | body
            for handler in statement.handlers:
                branch = set(handler_taint)
                self._process_block(handler.body, branch, prefix, path,
                                    findings, seen)
                handler_taint.update(branch)
            orelse = set(body)
            self._process_block(statement.orelse, orelse, prefix, path,
                                findings, seen)
            handler_taint.update(orelse)
            self._process_block(statement.finalbody, handler_taint, prefix,
                                path, findings, seen)
            tainted.clear()
            tainted.update(handler_taint)
            return
        if isinstance(statement, ast.Match):
            self._scan_expression(statement.subject, tainted, prefix, path,
                                  findings, seen)
            merged = set(tainted)
            for case in statement.cases:
                branch = set(tainted)
                if case.guard is not None:
                    self._scan_expression(case.guard, branch, prefix, path,
                                          findings, seen)
                self._process_block(case.body, branch, prefix, path,
                                    findings, seen)
                merged.update(branch)
            tainted.clear()
            tainted.update(merged)
            return
        value = self._statement_value(statement)
        if value is not None:
            self._scan_expression(value, tainted, prefix, path, findings, seen)
            names = self._assign_targets(statement)
            is_tainted = (_expr_has_source(value)
                          or _expr_uses_tainted(value, tainted))
            if isinstance(statement, ast.AugAssign):
                # ``x += y`` keeps any taint already on ``x``.
                is_tainted = is_tainted or any(
                    name.id in tainted for name in names)
            for name in names:
                if is_tainted:
                    tainted.add(name.id)
                else:
                    # Reassignment from clean data kills the label.
                    tainted.discard(name.id)
            return
        for child in ast.iter_child_nodes(statement):
            if isinstance(child, ast.expr):
                self._scan_expression(child, tainted, prefix, path,
                                      findings, seen)
