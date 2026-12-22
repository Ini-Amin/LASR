"""Active replay verification and deterministic PoC request minimization.

The helper executes a finding's replay request through the same gated
ToolExecutor used by workers. A replay matches when the evidence hash equals
the expected hash or, for dynamic responses, when the recorded verbatim quote
still appears in the replayed body. Minimization removes optional headers and
query parameters one at a time while preserving the match, yielding a smaller
reproducer without changing the HTTP method or path.
"""
from __future__ import annotations

import copy
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

OPTIONAL_BODY_KEYS = ("follow_redirects", "timeout", "max_bytes",
                      "tls_impersonate")


def evaluate_replay(result: dict[str, Any], *,
                    expected_sha256: str = "",
                    expected_quote: str = "") -> tuple[bool, str]:
    """Classify a replay result against the recorded evidence contract."""
    if result.get("error"):
        return False, "error"
    status = result.get("status")
    if isinstance(status, int) and status >= 400:
        # A 403/500 page can echo the quoted text (error copy, WAF page,
        # stack trace) without reproducing the finding.
        return False, "error_status"
    actual = str(result.get("evidence_sha256") or "")
    if expected_sha256 and actual and actual == expected_sha256:
        return True, "exact_sha256"
    quote = expected_quote or ""
    if quote:
        body = result.get("body")
        text = body.decode("utf-8", "replace") if isinstance(body, bytes) \
            else str(body or "")
        if quote in text:
            return True, "quote_contained"
    if not expected_sha256 and not expected_quote and actual:
        return True, "response_observed"
    return False, "mismatch"


def verify_replay(tools: Any, request: dict[str, Any], *,
                  expected_sha256: str = "",
                  expected_quote: str = "",
                  context: dict[str, Any] | None = None
                  ) -> dict[str, Any]:
    """Execute one replay request and report the match outcome."""
    if tools is None:
        return {"attempted": False, "matched": False, "match_mode": "no_executor",
                "error": "no replay executor configured", "result": {}}
    if not isinstance(request, dict) or not request:
        return {"attempted": False, "matched": False, "match_mode": "no_request",
                "error": "missing replay request", "result": {}}
    result = tools.execute("http_request", dict(request), context)
    matched, mode = evaluate_replay(
        result, expected_sha256=expected_sha256,
        expected_quote=expected_quote)
    return {
        "attempted": True,
        "matched": matched,
        "match_mode": mode,
        "status": result.get("status"),
        "evidence_sha256": str(result.get("evidence_sha256") or ""),
        "error": str(result.get("error") or ""),
        "result": result,
    }


def _candidate_removals(request: dict[str, Any]) -> list[tuple[str, Any]]:
    """Ordered list of (label, request_without_item) candidates."""
    candidates: list[tuple[str, dict[str, Any]]] = []
    headers = request.get("headers")
    if isinstance(headers, dict) and headers:
        for key in list(headers.keys()):
            variant = copy.deepcopy(request)
            variant_headers = dict(variant.get("headers") or {})
            variant_headers.pop(key, None)
            if variant_headers:
                variant["headers"] = variant_headers
            else:
                variant.pop("headers", None)
            candidates.append((f"header:{key}", variant))
    url = str(request.get("url") or "")
    if url:
        parsed = urlsplit(url)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        if len(pairs) > 1:
            for index, (name, _value) in enumerate(pairs):
                remaining = [pair for i, pair in enumerate(pairs) if i != index]
                variant = copy.deepcopy(request)
                variant["url"] = urlunsplit((
                    parsed.scheme, parsed.netloc, parsed.path,
                    urlencode(remaining), parsed.fragment))
                candidates.append((f"query:{name}", variant))
    body = request.get("body")
    if isinstance(body, str) and _is_form_body(request, body):
        pairs = parse_qsl(body, keep_blank_values=True)
        if len(pairs) > 1:
            for index, (name, _value) in enumerate(pairs):
                remaining = [pair for i, pair in enumerate(pairs) if i != index]
                variant = copy.deepcopy(request)
                variant["body"] = urlencode(remaining)
                candidates.append((f"body:{name}", variant))
    return candidates


_FORM_PAIR = re.compile(r"^[^=&?\s]+=[^&]*(?:&[^=&?\s]+=[^&]*)*$")


def _is_form_body(request: dict[str, Any], body: str) -> bool:
    """True only for urlencoded form bodies; JSON/XML must stay untouched."""
    headers = request.get("headers")
    content_type = ""
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == "content-type":
                content_type = str(value).lower()
                break
    if content_type:
        if "application/x-www-form-urlencoded" in content_type:
            return True
        return False
    return bool(_FORM_PAIR.match(body))


def removable_fields(request: dict[str, Any]) -> list[str]:
    """Return deterministic labels of fields minimization can try to remove."""
    return [label for label, _variant in _candidate_removals(request)]


def minimize_request(tools: Any, request: dict[str, Any], *,
                     expected_sha256: str = "",
                     expected_quote: str = "",
                     max_removals: int = 4,
                     context: dict[str, Any] | None = None
                     ) -> dict[str, Any]:
    """Greedily remove headers/query/body params while the replay still matches.

    Returns the minimized request, the list of removed fields, and the number
    of replay attempts made. Each attempt goes through the gated executor.
    The original request is never mutated.
    """
    if not isinstance(request, dict) or not request:
        return {"matched": False, "match_mode": "no_request",
                "request": copy.deepcopy(request), "removed": [],
                "attempts": 0}
    current = copy.deepcopy(request)
    removed: list[str] = []
    attempts = 0
    matched = False
    mode = "not_tried"
    tried_labels: set[str] = set()
    # max_removals bounds the number of replay requests, not just the number
    # of successful removals: a request with many rejected fields must not
    # fan out into unbounded traffic.
    while max_removals <= 0 or (len(removed) < max_removals and attempts < max_removals):
        progressed = False
        for label, candidate in _candidate_removals(current):
            if label in tried_labels:
                continue
            tried_labels.add(label)
            if max_removals > 0 and (len(removed) >= max_removals
                                     or attempts >= max_removals):
                break
            attempts += 1
            outcome = verify_replay(
                tools, candidate, expected_sha256=expected_sha256,
                expected_quote=expected_quote, context=context)
            if outcome["matched"]:
                current = candidate
                removed.append(label)
                matched = True
                mode = outcome["match_mode"]
                progressed = True
                break
        if not progressed:
            break
    if not matched:
        # No removal was verified; report the unmodified request and let the
        # caller decide whether the original replay matched.
        outcome = verify_replay(
            tools, current, expected_sha256=expected_sha256,
            expected_quote=expected_quote, context=context)
        attempts += 1
        matched = bool(outcome["matched"])
        mode = str(outcome["match_mode"])
    return {
        "matched": matched,
        "match_mode": mode,
        "request": current,
        "removed": removed,
        "attempts": attempts,
    }
