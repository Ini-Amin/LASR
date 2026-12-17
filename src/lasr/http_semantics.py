"""HTTP method semantics kept separate from gate risk.

``safe`` and ``idempotent`` describe the HTTP method contract. ``replay_safe``
is a stricter operational claim: a replay after an interrupted run cannot
change server state. It defaults to false because real applications often
give GET side effects (views, carts, tokens), so resume never assumes a
method is safe to replay unless an operator or tool explicitly says so.
"""
from __future__ import annotations

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})
IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE"})


def method_semantics(method: str, *, replay_safe: bool | None = None) -> dict:
    normalized = str(method or "GET").strip().upper() or "GET"
    return {
        "method": normalized,
        "safe": normalized in SAFE_METHODS,
        "idempotent": normalized in IDEMPOTENT_METHODS,
        "replay_safe": bool(replay_safe) if replay_safe is not None else False,
    }
