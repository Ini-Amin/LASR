"""Launch-group splitting for wide/wildcard scopes.

Splitting a wildcard scope into launch groups of 3 to 5 related hosts keeps
one noisy application from consuming an entire run's planner and worker
effort. This module is purely deterministic and offline: it partitions hosts
that are already known from the scope or from recorded events and emits
commands for the operator; it never executes a hunt.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from .tools_base import HuntScope

MIN_GROUP_SIZE = 3
MAX_GROUP_SIZE = 5


def _normalize(host: Any) -> str:
    value = str(host or "").strip().lower().rstrip(".")
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    return value


def _parent_domain(host: str) -> str:
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def hosts_from_events(events: Any, scope: HuntScope) -> list[str]:
    """Collect concrete hosts observed in recorded tool-call arguments."""
    found: set[str] = set()
    for event in events or ():
        payload = getattr(event, "payload", None) or {}
        if not isinstance(payload, dict):
            continue
        candidates: list[Any] = []
        arguments = payload.get("arguments")
        if isinstance(arguments, dict):
            candidates.append(arguments.get("url"))
            candidates.extend(arguments.get("urls") or [])
        for raw in candidates:
            text = str(raw or "")
            try:
                parsed = urlsplit(text)
                host = _normalize(parsed.hostname)
            except ValueError:
                continue
            if host and scope.allows(host):
                found.add(host)
    return sorted(found)


def build_launch_groups(hosts: Any, *, group_size: int = 4,
                        min_size: int = MIN_GROUP_SIZE,
                        max_size: int = MAX_GROUP_SIZE) -> list[list[str]]:
    """Partition concrete hosts into deterministic groups of 3 to 5 hosts."""
    max_size = max(min_size, min(int(group_size), max_size))
    clean = sorted({_normalize(item) for item in (hosts or ())
                    if _normalize(item) and not _normalize(item).startswith("*.")})
    if not clean:
        return []
    # Group related hosts (same parent domain) together, then balance group
    # sizes so no host is ever dropped and groups stay in [min_size, max_size]
    # whenever count >= min_size.
    ordered = sorted(clean, key=lambda host: (_parent_domain(host), host))
    count = len(ordered)
    if count <= max_size:
        return [ordered]
    if count <= MAX_GROUP_SIZE and count < min_size * 2:
        return [ordered]
    group_count = max(1, (count + max_size - 1) // max_size)
    if group_count * min_size > count:
        group_count = max(1, count // min_size)
    sizes = [count // group_count + (1 if i < count % group_count else 0)
             for i in range(group_count)]
    groups: list[list[str]] = []
    offset = 0
    for group_size_i in sizes:
        groups.append(ordered[offset:offset + group_size_i])
        offset += group_size_i
    return groups


def plan_launch_groups(target: str | None, scope: Any,
                       *, events: Any = None, group_size: int = 4,
                       min_size: int = MIN_GROUP_SIZE,
                       max_size: int = MAX_GROUP_SIZE) -> dict[str, Any]:
    """Plan launch groups for a concrete or wildcard scope."""
    hunt_scope = scope if isinstance(scope, HuntScope) else HuntScope.build(target, scope)
    exact = [host for host in hunt_scope.allowed_hosts if not host.startswith("*.")]
    observed = hosts_from_events(events or (), hunt_scope)
    known = sorted(set(exact) | set(observed))
    patterns = [host for host in hunt_scope.allowed_hosts if host.startswith("*.")]
    groups = build_launch_groups(known, group_size=group_size,
                                 min_size=min_size, max_size=max_size)
    return {
        "schema_version": 1,
        "scope": list(hunt_scope.allowed_hosts),
        "wildcard_patterns": patterns,
        "known_hosts": known,
        "observed_hosts": observed,
        "group_size": max(min_size, min(int(group_size), max_size)),
        "groups": groups,
        "unresolved_wildcards": bool(patterns and len(known) <= len(patterns)),
    }


def format_launch_groups(plan: dict[str, Any], *, db: str = "lasr.db") -> str:
    lines = [f"launch-groups: {len(plan['groups'])} group(s) "
             f"from {len(plan['known_hosts'])} host(s)"]
    if plan.get("unresolved_wildcards"):
        lines.append("warning: wildcard patterns have no observed concrete hosts; "
                     "run a recon pass or pass --host entries first")
    for index, group in enumerate(plan["groups"], 1):
        lines.append(f"  group {index}: {', '.join(group)}")
        lines.append(f"    lasr hunt --goal <goal> --db {db} "
                     f"--scope {','.join(group)}")
    return "\n".join(lines)
