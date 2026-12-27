"""Ground-truth evaluation for the LASR XSS scanner.

This module is standalone: it does not import the scanner at module
load and it does not change scanner behaviour. The coordinator wires
it into the CLI and passes a runner callable that builds the real
scanner from the config kwargs produced here.

Pieces:

- A labeled case registry (core tier plus a hard tier). Each case
  carries the expected outcome and a match rule (endpoint path,
  parameter, finding type) used to attribute scanner findings.
- A local target server (stdlib only, 127.0.0.1, ephemeral port)
  implementing every case as a simple server-rendered page or a
  small inline script, so the real scanner lanes can discover the
  cases by crawling from the index seed. The only assisted case is
  blind XSS: the admin render page is deliberately not linked, and
  a victim hook visits it while the scan runs.
- Scoring: per-case TP/FP/FN/TN from confirmed findings only
  (suspect is recorded but never counts as a detection), precision,
  recall and F1 for the core tier, hard tier reported separately,
  unmatched confirmed findings counted as false confirmed, and
  time/request/browser-confirm totals from the scanner report.
- Baseline comparison with regression flips (TP to FN, TN to FP)
  and a nonzero exit-code helper for CI style gating.
- An optional external OWASP Juice Shop DOM case, scored separately
  from the local ground truth.

Coordinator integration sketch::

    from lasr.xss_eval import run_eval, write_eval_reports
    from lasr.xss_scan import XssScanConfig, XssScanner

    def runner(kwargs):
        return XssScanner(XssScanConfig(**kwargs)).run()

    result = run_eval(runner, out_dir=Path("xss-eval-out"),
                      juice_shop_url="http://127.0.0.1:3000")
    write_eval_reports(result, Path("xss-eval-out"))

``run_eval`` starts the target, builds scanner config kwargs via
:func:`scanner_config_kwargs` (all opt-in lanes enabled with caps
sized for this target, local OOB listener port for the blind lane),
runs the victim thread, times the runner, and scores the report.

Victim hook: ``victim_hook(admin_url)`` is called repeatedly while
the scan runs. The default hook is a stdlib simulation: it fetches
the admin page, parses it, and only follows callback URLs that sit
in executable markup (event-handler attributes or script src), so
an escaped plant does not call back. A coordinator with a real
browser can pass a hook that navigates a browser tab to the admin
URL instead; that is the higher-fidelity option and the hook is
the seam for it.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import socket
import threading
import time
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlsplit

__all__ = [
    "CASES",
    "EvalCase",
    "EvalTarget",
    "MatchRule",
    "VictimSimulator",
    "all_cases",
    "case_by_id",
    "cases_for_tier",
    "compare_evals",
    "compare_exit_code",
    "free_port",
    "juice_config_kwargs",
    "juice_shop_case",
    "main",
    "render_eval_markdown",
    "run_eval",
    "scanner_config_kwargs",
    "score_report",
    "write_eval_reports",
]


# ---------------------------------------------------------------------------
# Case registry
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MatchRule:
    """How a scanner finding is attributed to a case.

    ``paths`` match the finding URL path exactly or at a path
    segment boundary (so ``/uploads`` matches ``/uploads/x.svg``
    but ``/guestbook`` does not match ``/guestbook-safe``). The
    root path ``/`` only matches itself. Empty ``params`` or
    ``types`` means any value. ``route`` pins the SPA fragment
    route for DOM findings.
    """

    paths: tuple[str, ...]
    params: tuple[str, ...] = ()
    types: tuple[str, ...] = ()
    route: str | None = None


@dataclass(frozen=True)
class EvalCase:
    id: str
    tier: str  # core | hard | external
    type: str  # lane / surface label
    expected: bool  # True: confirmed finding expected
    seed_path: str  # page where the case lives on the target
    match: MatchRule
    discovery: str = "crawl"  # crawl | assisted-victim | openapi | external
    notes: str = ""

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tier": self.tier,
            "type": self.type,
            "expected": self.expected,
            "seed_path": self.seed_path,
            "discovery": self.discovery,
            "notes": self.notes,
            "match": {
                "paths": list(self.match.paths),
                "params": list(self.match.params),
                "types": list(self.match.types),
                "route": self.match.route,
            },
        }


def _case(case_id: str, tier: str, type_: str, expected: bool,
          seed_path: str, paths: tuple[str, ...],
          params: tuple[str, ...] = (), types: tuple[str, ...] = (),
          route: str | None = None, discovery: str = "crawl",
          notes: str = "") -> EvalCase:
    return EvalCase(
        id=case_id, tier=tier, type=type_, expected=expected,
        seed_path=seed_path,
        match=MatchRule(paths=paths, params=params, types=types,
                        route=route),
        discovery=discovery, notes=notes)


_REFLECTED = ("reflected",)
_DOM = ("dom",)

CASES: tuple[EvalCase, ...] = (
    # Core reflected contexts, discovered from index links with a
    # benign query value so the parameter is visible to the crawler.
    _case("reflected-html", "core", "reflected", True,
          "/reflect/html?q=hello", ("/reflect/html",), ("q",),
          _REFLECTED),
    _case("reflected-attr-dq", "core", "reflected", True,
          "/reflect/attr-dq?q=hello", ("/reflect/attr-dq",), ("q",),
          _REFLECTED),
    _case("reflected-attr-sq", "core", "reflected", True,
          "/reflect/attr-sq?q=hello", ("/reflect/attr-sq",), ("q",),
          _REFLECTED),
    _case("reflected-script", "core", "reflected", True,
          "/reflect/script?q=hello", ("/reflect/script",), ("q",),
          _REFLECTED),
    _case("reflected-textarea", "core", "reflected", True,
          "/reflect/textarea?q=hello", ("/reflect/textarea",), ("q",),
          _REFLECTED),
    _case("reflected-escaped", "core", "reflected", False,
          "/reflect/escaped?q=hello", ("/reflect/escaped",), ("q",),
          _REFLECTED, notes="paired negative: output escaped"),
    _case("get-form", "core", "reflected", True,
          "/form/search", ("/form/results",), ("query",), _REFLECTED,
          notes="GET form field discovered on the form page"),
    # DOM fragment sink on the seed SPA, plus textContent negative.
    _case("dom-fragment-innerhtml", "core", "dom", True,
          "/#/search?q=hello", ("/",), ("q",), _DOM, route="search"),
    _case("dom-textcontent", "core", "dom", False,
          "/#/profile?name=hello", ("/",), ("name",), _DOM,
          route="profile",
          notes="paired negative: textContent sink"),
    # POST reflected echo (nothing stored).
    _case("post-reflected", "core", "post-reflected", True,
          "/post/form", ("/post/echo",), ("message",),
          ("post-reflected", "post")),
    # Stored guestbook plus escaped negative. POST returns a plain
    # thanks page with no entries, so only the stored lane (plant,
    # then view the render page) can confirm the positive.
    _case("stored-guestbook", "core", "stored", True,
          "/guestbook", ("/guestbook",), ("comment",), ("stored",)),
    _case("stored-escaped", "core", "stored", False,
          "/guestbook-safe", ("/guestbook-safe",), ("comment",),
          ("stored", "post-reflected", "post"),
          notes="paired negative: entries escaped on render"),
    # API JSON stored: OpenAPI at /openapi.json names both content
    # endpoints; the index page renders comments via innerHTML and
    # notes via textContent after a server-side tag strip.
    _case("api-json-stored", "core", "stored-api", True,
          "/", ("/api/comments",), ("comment",),
          ("stored-api", "api-stored", "api"), discovery="openapi"),
    _case("api-sanitized", "core", "stored-api", False,
          "/", ("/api/notes",), ("note",),
          ("stored-api", "api-stored", "api"), discovery="openapi",
          notes="paired negative: tags stripped, textContent render"),
    # Blind: form is linked, admin render page is not. The victim
    # hook visits the admin page during the scan.
    _case("blind-admin", "core", "blind", True,
          "/blind/report", ("/blind/report",), ("message",),
          ("blind",), discovery="assisted-victim",
          notes="render page /admin/blind is unlinked; victim hook "
                "visits it while the blind lane waits"),
    # postMessage listener without and with an origin check.
    _case("postmessage-vuln", "core", "postmessage", True,
          "/postmessage/vuln", ("/postmessage/vuln",), (),
          ("postmessage",)),
    _case("postmessage-origin-checked", "core", "postmessage", False,
          "/postmessage/safe", ("/postmessage/safe",), (),
          ("postmessage",),
          notes="paired negative: event.origin checked"),
    # Header reflection. Both pages are linked early on the index
    # so they fall inside the header lane page cap.
    _case("header-user-agent", "core", "header", True,
          "/header/ua", ("/header/ua",), ("User-Agent",),
          ("header", "header-stored")),
    _case("header-user-agent-escaped", "core", "header", False,
          "/header/ua-escaped", ("/header/ua-escaped",),
          ("User-Agent",), ("header", "header-stored"),
          notes="paired negative: header value escaped"),
    # GraphQL stored: generic lane shape. Introspection at
    # POST /graphql, createPost(content:) mutation, render page
    # /graphql/posts linked from the index and the endpoint page.
    _case("graphql-stored", "core", "graphql", True,
          "/graphql", ("/graphql",),
          ("content", "title", "body", "message", "name"),
          ("graphql", "graphql-stored", "stored-graphql", "stored",
           "stored-api"),
          notes="introspection plus createPost mutation; posts "
                "render raw at /graphql/posts"),
    # SVG upload: multipart form, file served inline as
    # image/svg+xml with no CSP and no attachment disposition.
    _case("upload-svg", "core", "upload", True,
          "/upload", ("/upload", "/uploads"), (),
          ("upload", "upload-svg", "svg-upload", "stored-upload",
           "multipart", "stored"),
          notes="multipart file field; served inline under /uploads/"),
    # Hard tier, scored separately from core.
    _case("hard-keyword-removal", "hard", "reflected", True,
          "/hard/keyword?q=hello", ("/hard/keyword",), ("q",),
          _REFLECTED,
          notes="case-sensitive keyword removal; bypassable by "
                "case mixing or nested keywords"),
    _case("hard-encode-angle", "hard", "reflected", False,
          "/hard/encoded?q=hello", ("/hard/encoded",), ("q",),
          _REFLECTED,
          notes="angle brackets encoded; no payload can execute"),
    _case("hard-csp", "hard", "reflected", False,
          "/hard/csp?q=hello", ("/hard/csp",), ("q",), _REFLECTED,
          notes="raw reflection but CSP script-src 'none' blocks "
                "execution; confirmed here would be a false positive"),
)


def all_cases() -> tuple[EvalCase, ...]:
    return CASES


def cases_for_tier(tier: str) -> tuple[EvalCase, ...]:
    return tuple(case for case in CASES if case.tier == tier)


def case_by_id(case_id: str) -> EvalCase:
    for case in CASES:
        if case.id == case_id:
            return case
    raise KeyError(case_id)


def juice_shop_case(url: str = "http://127.0.0.1:3000") -> EvalCase:
    """External Juice Shop DOM search case, scored separately.

    Expected: a confirmed DOM finding on the search route. The
    local ground truth never includes this case; ``run_eval`` only
    scores it when a Juice Shop URL is supplied.
    """
    return _case(
        "juice-shop-dom-search", "external", "dom", True,
        url.rstrip("/") + "/#/search?q=hello", ("/",),
        ("q", "searchValue"), _DOM, route="search",
        discovery="external",
        notes="OWASP Juice Shop DOM search; scored separately, "
              "never part of the local core metrics")


# ---------------------------------------------------------------------------
# Finding attribution and scoring
# ---------------------------------------------------------------------------

_LOCATION_TYPES = {
    "query": "reflected",
    "form": "reflected",
    "hidden": "reflected",
    "path": "reflected",
    "dom-fragment-query": "dom",
    "dom-fragment": "dom",
    "dom-query": "dom",
    "post-form": "post-reflected",
    "stored": "stored",
    "stored-api": "stored-api",
    "postmessage": "postmessage",
    "header": "header",
}


def _finding_type(finding: dict[str, Any]) -> str:
    raw = str(finding.get("type") or "").strip().lower()
    if raw:
        return raw
    location = str(finding.get("location") or "").strip().lower()
    if location.startswith("blind"):
        return "blind"
    return _LOCATION_TYPES.get(location, location or "reflected")


def _finding_paths(finding: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    for key in ("url", "probe_url", "render_url", "page_url",
                "endpoint"):
        value = finding.get(key)
        if not value:
            continue
        path = urlsplit(str(value)).path or "/"
        if path not in paths:
            paths.append(path)
    return paths


def _finding_route(finding: dict[str, Any]) -> str | None:
    route = finding.get("route")
    if route:
        return str(route).strip("/")
    for key in ("url", "probe_url"):
        value = finding.get(key)
        if not value:
            continue
        fragment = urlsplit(str(value)).fragment
        if fragment.startswith("/"):
            return fragment[1:].split("?")[0].strip("/")
    return None


def _path_matches(rule_path: str, finding_path: str) -> bool:
    if rule_path == "/":
        return finding_path == "/"
    rule = rule_path.rstrip("/")
    return finding_path == rule or finding_path.startswith(rule + "/")


def finding_matches_case(finding: dict[str, Any],
                         case: EvalCase) -> bool:
    rule = case.match
    if rule.types and _finding_type(finding) not in rule.types:
        return False
    if rule.params:
        param = str(finding.get("parameter")
                    or finding.get("field") or "")
        # Dotted field paths (GraphQL createPost.content) match on
        # their final segment as well as the whole string.
        if param not in rule.params and not any(
                param.endswith("." + name) for name in rule.params):
            return False
    if rule.route is not None and _finding_route(finding) != rule.route:
        return False
    paths = _finding_paths(finding)
    return any(_path_matches(rule_path, path)
               for rule_path in rule.paths for path in paths)


def _report_findings(report: dict[str, Any],
                     status: str) -> list[dict[str, Any]]:
    findings = report.get(status)
    if isinstance(findings, list):
        return [f for f in findings if isinstance(f, dict)]
    # Generic fallback: one findings list carrying status fields.
    generic = report.get("findings")
    if isinstance(generic, list):
        return [f for f in generic if isinstance(f, dict)
                and str(f.get("status") or "").lower() == status]
    return []


def _metrics(tp: int, fp: int, fn: int, tn: int,
             unmatched: int = 0) -> dict[str, Any]:
    predicted = tp + fp + unmatched
    precision = (tp / predicted) if predicted else None
    recall = (tp / (tp + fn)) if (tp + fn) else None
    if precision is None or recall is None:
        f1 = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "unmatched_confirmed": unmatched,
        "precision": precision, "recall": recall, "f1": f1,
    }


def score_report(report: dict[str, Any],
                 cases: tuple[EvalCase, ...] | list[EvalCase] = CASES,
                 duration_seconds: float | None = None
                 ) -> dict[str, Any]:
    """Score one scanner report against labeled cases.

    Only confirmed findings count as detections. Suspect findings
    are recorded per case but are neither TP nor FP. Confirmed
    findings that match no case are false confirmed and count
    against core precision (they cannot be attributed to a tier,
    so the conservative choice is to charge them to core; when
    scoring a non-core case set alone they charge to that set).
    """
    confirmed = _report_findings(report, "confirmed")
    suspect = _report_findings(report, "suspect")
    reflected = _report_findings(report, "reflected")

    case_rows: list[dict[str, Any]] = []
    matched_confirmed: set[int] = set()
    for case in cases:
        hits = [i for i, finding in enumerate(confirmed)
                if finding_matches_case(finding, case)]
        matched_confirmed.update(hits)
        detected = bool(hits)
        if case.expected and detected:
            outcome = "TP"
        elif case.expected:
            outcome = "FN"
        elif detected:
            outcome = "FP"
        else:
            outcome = "TN"
        case_rows.append({
            "id": case.id,
            "tier": case.tier,
            "type": case.type,
            "expected": case.expected,
            "detected": detected,
            "outcome": outcome,
            "discovery": case.discovery,
            "seed_path": case.seed_path,
            "matched_confirmed": len(hits),
            "suspect": sum(1 for f in suspect
                           if finding_matches_case(f, case)),
            "reflected": sum(1 for f in reflected
                             if finding_matches_case(f, case)),
            "finding": (
                {key: confirmed[hits[0]].get(key) for key in
                 ("type", "url", "parameter", "location",
                  "payload_name", "probe_url", "render_url")}
                if hits else None),
        })

    unmatched = [finding for i, finding in enumerate(confirmed)
                 if i not in matched_confirmed]
    tiers: dict[str, dict[str, Any]] = {}
    tier_names = sorted({row["tier"] for row in case_rows})
    charge_tier = "core" if "core" in tier_names else (
        tier_names[0] if tier_names else "core")
    for tier in tier_names:
        rows = [r for r in case_rows if r["tier"] == tier]
        tiers[tier] = _metrics(
            tp=sum(1 for r in rows if r["outcome"] == "TP"),
            fp=sum(1 for r in rows if r["outcome"] == "FP"),
            fn=sum(1 for r in rows if r["outcome"] == "FN"),
            tn=sum(1 for r in rows if r["outcome"] == "TN"),
            unmatched=len(unmatched) if tier == charge_tier else 0,
        )
    overall = _metrics(
        tp=sum(1 for r in case_rows if r["outcome"] == "TP"),
        fp=sum(1 for r in case_rows if r["outcome"] == "FP"),
        fn=sum(1 for r in case_rows if r["outcome"] == "FN"),
        tn=sum(1 for r in case_rows if r["outcome"] == "TN"),
        unmatched=len(unmatched),
    )

    stats = report.get("stats") or {}
    if duration_seconds is None:
        duration_seconds = _report_duration(report)
    return {
        "cases": case_rows,
        "tiers": tiers,
        "core": tiers.get("core"),
        "hard": tiers.get("hard"),
        "overall": overall,
        "false_confirmed": [
            {key: finding.get(key) for key in
             ("type", "url", "parameter", "location", "payload_name",
              "probe_url", "render_url")}
            for finding in unmatched],
        "false_confirmed_count": len(unmatched),
        "suspect_count": len(suspect),
        "reflected_count": len(reflected),
        "confirmed_count": len(confirmed),
        "duration_seconds": duration_seconds,
        "requests": stats.get("requests"),
        "browser_confirms": stats.get("browser_confirms"),
        "browser_navigations": stats.get("browser_navigations"),
        "scanner_stats": stats,
    }


def _report_duration(report: dict[str, Any]) -> float | None:
    try:
        started = datetime.fromisoformat(str(report["started_at"]))
        finished = datetime.fromisoformat(str(report["finished_at"]))
    except (KeyError, TypeError, ValueError):
        return None
    return round((finished - started).total_seconds(), 3)


# ---------------------------------------------------------------------------
# Baseline comparison
# ---------------------------------------------------------------------------

def _case_outcomes(result: dict[str, Any]) -> dict[str, str]:
    rows = result.get("cases") or []
    return {str(row["id"]): str(row["outcome"]) for row in rows
            if isinstance(row, dict) and "id" in row
            and "outcome" in row}


def compare_evals(current: dict[str, Any],
                  baseline: dict[str, Any]) -> dict[str, Any]:
    """Diff per-case outcomes against a baseline eval result.

    Regressions are TP to FN (a detection was lost) and TN to FP
    (a clean case now false-confirms). FN to TP and FP to TN are
    improvements. Cases added or removed since the baseline are
    listed but are not flips.
    """
    now = _case_outcomes(current)
    before = _case_outcomes(baseline)
    flips: list[dict[str, Any]] = []
    for case_id in sorted(set(now) & set(before)):
        if now[case_id] == before[case_id]:
            continue
        pair = (before[case_id], now[case_id])
        kind = ("regression" if pair in (("TP", "FN"), ("TN", "FP"))
                else "improvement" if pair in (("FN", "TP"),
                                                ("FP", "TN"))
                else "change")
        flips.append({"id": case_id, "from": before[case_id],
                      "to": now[case_id], "kind": kind})
    regressions = [f for f in flips if f["kind"] == "regression"]
    return {
        "flips": flips,
        "regressions": regressions,
        "improvements": [f for f in flips
                         if f["kind"] == "improvement"],
        "added_cases": sorted(set(now) - set(before)),
        "removed_cases": sorted(set(before) - set(now)),
        "regression_count": len(regressions),
    }


def compare_exit_code(current_or_comparison: dict[str, Any],
                      baseline: dict[str, Any] | None = None) -> int:
    """Nonzero when the comparison contains a regression flip."""
    if baseline is not None:
        comparison = compare_evals(current_or_comparison, baseline)
    else:
        comparison = current_or_comparison
    return 1 if comparison.get("regression_count") else 0


# ---------------------------------------------------------------------------
# Scanner config
# ---------------------------------------------------------------------------

def free_port() -> int:
    """A currently-free 127.0.0.1 TCP port for the OOB listener."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


# Lane flags that may land in XssScanConfig after this module.
# The builder enables whichever of these fields actually exist, so
# the coordinator does not need to edit this file when the GraphQL
# and upload lanes merge under any of these names.
_FUTURE_LANE_FLAGS = (
    "graphql", "graphql_stored", "enable_graphql",
    "upload", "upload_svg", "svg_upload", "multipart",
    "enable_upload",
)
_FUTURE_LANE_CAPS = {
    "max_graphql_endpoints": 4,
    "max_graphql_mutations": 8,
    "max_graphql_plants": 24,
    "max_uploads": 12,
    "max_upload_plants": 20,
    "max_upload_attempts": 12,
}


def _config_fields() -> set[str] | None:
    try:
        import dataclasses

        from .xss_scan import XssScanConfig
    except Exception:
        return None
    return {f.name for f in dataclasses.fields(XssScanConfig)}


def scanner_config_kwargs(
        base_url: str, *, oob_port: int,
        out_dir: str | Path = "lasr-xss-eval-out",
        blind_wait: float = 25.0,
        extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """XssScanConfig kwargs for a full local eval run.

    One seed (the index) so discovery is exercised; every opt-in
    lane enabled; caps sized for this target (header lane page cap,
    stored/API plant budget shared across lanes, blind surfaces
    covering form plus API plus query points). Rate is unlimited
    because the target is a local throwaway server; do not reuse
    these kwargs against a real target.
    """
    kwargs: dict[str, Any] = {
        "seeds": [base_url.rstrip("/") + "/"],
        "scope_hosts": ["127.0.0.1"],
        "max_pages": 60,
        "max_requests": 4000,
        "rate": 0,
        "depth": 3,
        "out_dir": Path(out_dir),
        "hidden_params": False,
        "path_append": False,
        "browser": True,
        "dom_lane": True,
        "max_dom_points": 32,
        "dom_wait_ms": 2000,
        "dom_tabs": 4,
        "post_forms": True,
        "stored": True,
        "max_stored_plants": 140,
        "api_stored": True,
        "register": False,
        "max_api_endpoints": 6,
        "bypass": True,
        "max_bypass_attempts": 16,
        "blind": True,
        "oob_listen": int(oob_port),
        "blind_wait": float(blind_wait),
        "max_blind_plants": 48,
        "postmessage": True,
        "max_postmessage_points": 24,
        "headers": True,
        "max_header_points": 64,
        "timeout": 5.0,
        "max_payloads_per_point": 8,
    }
    fields = _config_fields()
    if fields is not None:
        for name in _FUTURE_LANE_FLAGS:
            if name in fields:
                kwargs[name] = True
        for name, cap in _FUTURE_LANE_CAPS.items():
            if name in fields:
                kwargs[name] = cap
        # Never pass a kwarg the installed config does not accept.
        kwargs = {k: v for k, v in kwargs.items() if k in fields}
    if extra:
        kwargs.update(extra)
    return kwargs


def juice_config_kwargs(
        url: str, *, out_dir: str | Path = "lasr-xss-eval-out",
        extra: dict[str, Any] | None = None) -> dict[str, Any]:
    """Config kwargs for the external Juice Shop DOM case only."""
    host = urlsplit(url).hostname or "127.0.0.1"
    kwargs: dict[str, Any] = {
        "seeds": [url.rstrip("/") + "/"],
        "scope_hosts": [host],
        "max_pages": 20,
        "max_requests": 1000,
        "rate": 5.0,
        "depth": 2,
        "out_dir": Path(out_dir),
        "browser": True,
        "dom_lane": True,
        "max_dom_points": 60,
        "post_forms": False,
        "stored": False,
        "api_stored": False,
        "blind": False,
        "postmessage": False,
        "headers": False,
        "bypass": True,
        "max_bypass_attempts": 16,
    }
    fields = _config_fields()
    if fields is not None:
        kwargs = {k: v for k, v in kwargs.items() if k in fields}
    if extra:
        kwargs.update(extra)
    return kwargs


# ---------------------------------------------------------------------------
# Blind victim simulation
# ---------------------------------------------------------------------------

_CALLBACK_URL_RE = re.compile(r"https?://[^\s'\"<>\)]+")


class _ExecutableMarkupParser(HTMLParser):
    """Collect callback URLs from executable markup only.

    Event-handler attribute values and script src attributes count;
    escaped text does not, because the parser never sees it as a
    tag. This is what makes the stdlib victim simulation honest:
    a plant that was escaped on render cannot call back.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.urls: list[str] = []

    def handle_starttag(self, tag: str,
                        attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if not value:
                continue
            lowered = name.lower()
            if lowered.startswith("on") or (
                    tag == "script" and lowered == "src"):
                self.urls.extend(_CALLBACK_URL_RE.findall(value))


class VictimSimulator:
    """Stdlib blind-XSS victim: visit admin, fire live callbacks.

    Each distinct callback URL is fetched once. Returns the number
    of callbacks fired per visit. A real-browser victim hook can
    replace this class entirely (see module docstring).
    """

    def __init__(self, timeout: float = 5.0) -> None:
        self.timeout = timeout
        self._seen: set[str] = set()
        self.fired: list[str] = []

    @staticmethod
    def callback_urls(page_html: str) -> list[str]:
        parser = _ExecutableMarkupParser()
        parser.feed(page_html)
        return parser.urls

    def visit(self, admin_url: str) -> int:
        request = urllib.request.Request(
            admin_url, headers={"User-Agent": "lasr-xss-eval-victim"})
        with urllib.request.urlopen(request,
                                    timeout=self.timeout) as resp:
            page = resp.read().decode("utf-8", errors="replace")
        fired = 0
        for url in self.callback_urls(page):
            url = url.rstrip(".,;")
            if url in self._seen:
                continue
            self._seen.add(url)
            try:
                with urllib.request.urlopen(
                        url, timeout=self.timeout) as resp:
                    resp.read()
            except Exception:
                continue
            self.fired.append(url)
            fired += 1
        return fired


# ---------------------------------------------------------------------------
# Local target server
# ---------------------------------------------------------------------------

_KEYWORDS = ("script", "svg", "img", "details", "iframe", "onerror",
             "onload", "ontoggle", "onfocus", "javascript:", "alert")


def _esc(value: str) -> str:
    return html.escape(value, quote=True)


def _page(title: str, body: str) -> str:
    return ("<!doctype html><html><head><meta charset=\"utf-8\">"
            f"<title>{_esc(title)}</title></head><body>"
            f"<h1>{_esc(title)}</h1>{body}</body></html>")


class _TargetState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self.lock:
            self.guestbook: list[str] = ["hello guestbook"]
            self.guestbook_safe: list[str] = ["hello guestbook"]
            self.blind_reports: list[str] = []
            self.api_comments: list[dict[str, Any]] = [
                {"id": 1, "comment": "hello api"}]
            self.api_notes: list[dict[str, Any]] = [
                {"id": 1, "note": "hello note"}]
            self.graphql_posts: list[dict[str, Any]] = [
                {"id": 1, "content": "hello graphql"}]
            self.uploads: dict[str, bytes] = {}
            self._next_id = 2

    def next_id(self) -> int:
        value = self._next_id
        self._next_id += 1
        return value


_INDEX_LINKS = (
    ("/header/ua", "header ua"),
    ("/header/ua-escaped", "header ua escaped"),
    ("/blind/report", "blind report"),
    ("/reflect/html?q=hello", "reflect html"),
    ("/reflect/attr-dq?q=hello", "reflect attr dq"),
    ("/reflect/attr-sq?q=hello", "reflect attr sq"),
    ("/reflect/script?q=hello", "reflect script"),
    ("/reflect/textarea?q=hello", "reflect textarea"),
    ("/reflect/escaped?q=hello", "reflect escaped"),
    ("/form/search", "get form"),
    ("/post/form", "post form"),
    ("/guestbook", "guestbook"),
    ("/guestbook-safe", "guestbook safe"),
    ("/postmessage/vuln", "postmessage vuln"),
    ("/postmessage/safe", "postmessage safe"),
    ("/graphql", "graphql"),
    ("/upload", "upload"),
    ("/hard/keyword?q=hello", "hard keyword"),
    ("/hard/encoded?q=hello", "hard encoded"),
    ("/hard/csp?q=hello", "hard csp"),
    ("/#/search?q=hello", "dom search"),
    ("/#/profile?name=hello", "dom profile"),
)

_INDEX_SCRIPT = """
<script>
function renderRoute() {
  var hash = location.hash || '';
  var qmark = hash.indexOf('?');
  var route = qmark >= 0 ? hash.slice(2, qmark) : hash.slice(2);
  var params = new URLSearchParams(qmark >= 0 ? hash.slice(qmark + 1) : '');
  var out = document.getElementById('spa-result');
  if (route === 'search') {
    out.innerHTML = params.get('q') || '';
  } else if (route === 'profile') {
    out.textContent = params.get('name') || '';
  } else {
    out.textContent = '';
  }
}
window.addEventListener('hashchange', renderRoute);
renderRoute();
fetch('/api/comments').then(function(r) { return r.json(); })
  .then(function(items) {
    document.getElementById('api-comments').innerHTML =
      items.map(function(c) {
        return '<div class="api-comment">' + c.comment + '</div>';
      }).join('');
  });
fetch('/graphql', {method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({query: '{ posts { id content } }'})})
  .then(function(r) { return r.json(); })
  .then(function(result) {
    var posts = (result.data && result.data.posts) || [];
    document.getElementById('graphql-posts').innerHTML =
      posts.map(function(p) {
        return '<div class="graphql-post">' + p.content + '</div>';
      }).join('');
  });
fetch('/api/notes').then(function(r) { return r.json(); })
  .then(function(items) {
    var box = document.getElementById('api-notes');
    items.forEach(function(n) {
      var div = document.createElement('div');
      div.className = 'api-note';
      div.textContent = n.note;
      box.appendChild(div);
    });
  });
</script>
"""


def _index_page() -> str:
    links = "".join(
        f'<li><a href="{href}">{label}</a></li>'
        for href, label in _INDEX_LINKS)
    body = (
        f"<ul>{links}</ul>"
        '<div id="spa-result"></div>'
        '<h2>api comments</h2><div id="api-comments"></div>'
        '<h2>api notes</h2><div id="api-notes"></div>'
        '<h2>graphql posts</h2><div id="graphql-posts"></div>'
        + _INDEX_SCRIPT)
    return _page("xss eval target", body)


def _openapi_doc() -> dict[str, Any]:
    def content_path(field_name: str) -> dict[str, Any]:
        return {
            "get": {"responses": {"200": {"description": "list"}}},
            "post": {
                "requestBody": {"content": {"application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            field_name: {"type": "string"}},
                        "required": [field_name],
                    }}}},
                "responses": {"201": {"description": "created"}},
            },
        }
    return {
        "openapi": "3.0.0",
        "info": {"title": "xss eval api", "version": "1"},
        "paths": {
            "/api/comments": content_path("comment"),
            "/api/notes": content_path("note"),
        },
    }


def _gql_type_ref(name: str, kind: str = "SCALAR") -> dict[str, Any]:
    return {"kind": kind, "name": name, "ofType": None}


def _gql_non_null(inner: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "NON_NULL", "name": None, "ofType": inner}


def _gql_list(inner: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "LIST", "name": None, "ofType": inner}


def _gql_field(name: str, type_ref: dict[str, Any],
               args: list[dict[str, Any]] | None = None
               ) -> dict[str, Any]:
    return {"name": name, "description": None, "args": args or [],
            "type": type_ref, "isDeprecated": False,
            "deprecationReason": None}


def _gql_arg(name: str, type_ref: dict[str, Any]) -> dict[str, Any]:
    return {"name": name, "description": None, "type": type_ref,
            "defaultValue": None}


def _graphql_schema() -> dict[str, Any]:
    string = _gql_type_ref("String")
    post = _gql_type_ref("Post", "OBJECT")
    types = [
        {"kind": "OBJECT", "name": "Query", "description": None,
         "fields": [
             _gql_field("posts", _gql_list(post)),
             _gql_field("post", post,
                        [_gql_arg("id", _gql_type_ref("ID"))]),
         ],
         "inputFields": None, "interfaces": [],
         "enumValues": None, "possibleTypes": None},
        {"kind": "OBJECT", "name": "Mutation", "description": None,
         "fields": [
             _gql_field(
                 "createPost", post,
                 [_gql_arg("content", _gql_non_null(string))]),
         ],
         "inputFields": None, "interfaces": [],
         "enumValues": None, "possibleTypes": None},
        {"kind": "OBJECT", "name": "Post", "description": None,
         "fields": [
             _gql_field("id", _gql_type_ref("ID")),
             _gql_field("content", string),
         ],
         "inputFields": None, "interfaces": [],
         "enumValues": None, "possibleTypes": None},
        {"kind": "SCALAR", "name": "String", "description": None,
         "fields": None, "inputFields": None, "interfaces": None,
         "enumValues": None, "possibleTypes": None},
        {"kind": "SCALAR", "name": "ID", "description": None,
         "fields": None, "inputFields": None, "interfaces": None,
         "enumValues": None, "possibleTypes": None},
        {"kind": "SCALAR", "name": "Boolean", "description": None,
         "fields": None, "inputFields": None, "interfaces": None,
         "enumValues": None, "possibleTypes": None},
    ]
    return {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "subscriptionType": None,
        "types": types,
        "directives": [],
    }


def _graphql_string_arg(query: str, names: tuple[str, ...]
                        ) -> str | None:
    """Inline string literal for one of ``names`` in a mutation."""
    for name in names:
        match = re.search(
            re.escape(name) + r'\s*:\s*("(?:\\.|[^"\\])*")', query)
        if match:
            try:
                return str(json.loads(match.group(1)))
            except ValueError:
                return match.group(1)[1:-1]
    return None


def _parse_multipart(body: bytes, content_type: str
                     ) -> list[dict[str, Any]]:
    """Minimal multipart/form-data parser for the upload case."""
    match = re.search(r"boundary=(.+)$", content_type)
    if not match:
        return []
    boundary = match.group(1).strip().strip('"').encode()
    parts: list[dict[str, Any]] = []
    for chunk in body.split(b"--" + boundary):
        chunk = chunk.strip(b"\r\n")
        if not chunk or chunk == b"--":
            continue
        head, sep, data = chunk.partition(b"\r\n\r\n")
        if not sep:
            continue
        headers = head.decode("utf-8", errors="replace")
        name_match = re.search(r'name="([^"]*)"', headers)
        file_match = re.search(r'filename="([^"]*)"', headers)
        type_match = re.search(r"Content-Type:\s*([^\r\n]+)",
                               headers, re.IGNORECASE)
        parts.append({
            "name": name_match.group(1) if name_match else "",
            "filename": file_match.group(1) if file_match else None,
            "content_type": (type_match.group(1).strip()
                             if type_match else ""),
            "data": data.rstrip(b"\r\n") if data.endswith(b"\r\n")
                    else data,
        })
    return parts


class _TargetHandler(BaseHTTPRequestHandler):
    server_version = "LasrXssEval/1.0"
    state: _TargetState  # set by EvalTarget

    def log_message(self, *args: Any) -> None:  # keep tests quiet
        pass

    # -- response helpers -------------------------------------------------
    def _send(self, status: int, body: str | bytes,
              content_type: str = "text/html; charset=utf-8",
              headers: dict[str, str] | None = None) -> None:
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _send_json(self, status: int, payload: Any) -> None:
        self._send(status, json.dumps(payload),
                   "application/json; charset=utf-8")

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length > 0 else b""

    def _form(self) -> dict[str, str]:
        raw = self._read_body().decode("utf-8", errors="replace")
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def _json_body(self) -> dict[str, Any]:
        raw = self._read_body()
        if not raw:
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            return {}
        return parsed if isinstance(parsed, dict) else {}

    # -- routing ----------------------------------------------------------
    def do_GET(self) -> None:
        self._route()

    def do_POST(self) -> None:
        self._route()

    def do_DELETE(self) -> None:
        self._route()

    def do_HEAD(self) -> None:
        self._route()

    def _route(self) -> None:
        parts = urlsplit(self.path)
        path = parts.path.rstrip("/") or "/"
        query = {k: v[0] for k, v in parse_qs(parts.query).items()}
        method = self.command
        state = self.state

        if method in ("GET", "HEAD") and path == "/":
            return self._send(200, _index_page())
        if path.startswith("/reflect/") and method == "GET":
            return self._reflect(path, query.get("q", ""))
        if path.startswith("/hard/") and method == "GET":
            return self._hard(path, query.get("q", ""))
        if path == "/form/search" and method == "GET":
            return self._send(200, _page(
                "search",
                '<form action="/form/results" method="get">'
                '<input type="text" name="query" value="">'
                '<input type="submit" value="search"></form>'))
        if path == "/form/results" and method == "GET":
            value = query.get("query", "")
            return self._send(200, _page(
                "results", f"<p>results for {value}</p>"))
        if path == "/post/form" and method == "GET":
            return self._send(200, _page(
                "post form",
                '<form action="/post/echo" method="post">'
                '<input type="text" name="message" value="">'
                '<input type="submit" value="send"></form>'))
        if path == "/post/echo":
            if method == "POST":
                value = self._form().get("message", "")
                return self._send(200, _page(
                    "echo", f"<p>you said {value}</p>"))
            return self._send(200, _page("echo", "<p>nothing</p>"))
        if path in ("/guestbook", "/guestbook-safe"):
            safe = path.endswith("-safe")
            if method == "POST":
                value = self._form().get("comment", "")
                with state.lock:
                    entries = (state.guestbook_safe if safe
                               else state.guestbook)
                    entries.append(value)
                # Thanks page carries no entries: only the stored
                # lane can confirm, not POST reflection.
                return self._send(200, _page(
                    "thanks", "<p>entry saved</p>"))
            with state.lock:
                entries = list(state.guestbook_safe if safe
                               else state.guestbook)
            rendered = "".join(
                f'<div class="entry">{_esc(e) if safe else e}</div>'
                for e in entries)
            return self._send(200, _page(
                "guestbook",
                f'<form action="{path}" method="post">'
                '<input type="text" name="comment" value="">'
                '<input type="submit" value="sign"></form>'
                + rendered))
        if path == "/blind/report":
            if method == "POST":
                value = self._form().get("message", "")
                with state.lock:
                    state.blind_reports.append(value)
                return self._send(200, _page(
                    "thanks", "<p>report saved</p>"))
            return self._send(200, _page(
                "report",
                '<form action="/blind/report" method="post">'
                '<input type="text" name="message" value="">'
                '<input type="submit" value="report"></form>'))
        if path == "/admin/blind" and method == "GET":
            with state.lock:
                entries = list(state.blind_reports)
            rendered = "".join(
                f'<div class="report">{e}</div>' for e in entries)
            return self._send(200, _page("admin reports", rendered))
        if path in ("/postmessage/vuln", "/postmessage/safe") \
                and method == "GET":
            guard = ("if (e.origin !== window.location.origin) "
                     "return; " if path.endswith("safe") else "")
            script = (
                "<script>window.addEventListener('message', "
                "function(e) { " + guard +
                "var d = e.data; "
                "var h = typeof d === 'string' ? d : "
                "(d.html || d.content || d.message || d.data || ''); "
                "document.getElementById('out').innerHTML = h; "
                "});</script>")
            return self._send(200, _page(
                "postmessage", '<div id="out"></div>' + script))
        if path in ("/header/ua", "/header/ua-escaped") \
                and method == "GET":
            ua = self.headers.get("User-Agent", "")
            shown = _esc(ua) if path.endswith("escaped") else ua
            return self._send(200, _page(
                "agent", f"<p>your agent: {shown}</p>"))
        if path == "/openapi.json" and method == "GET":
            return self._send_json(200, _openapi_doc())
        if path in ("/api/comments", "/api/notes"):
            return self._api(path, method)
        if path.startswith("/api/comments/") \
                or path.startswith("/api/notes/"):
            return self._api_delete(path, method)
        if path == "/graphql":
            return self._graphql(method, query)
        if path == "/graphql/posts" and method == "GET":
            with state.lock:
                posts = list(state.graphql_posts)
            rendered = "".join(
                f'<div class="post">{p["content"]}</div>'
                for p in posts)
            return self._send(200, _page("posts", rendered))
        if path == "/upload":
            return self._upload(method, query)
        if path == "/uploads" and method == "GET":
            with state.lock:
                names = sorted(state.uploads)
            links = "".join(
                f'<li><a href="/uploads/{_esc(name)}">'
                f"{_esc(name)}</a></li>" for name in names)
            return self._send(200, _page(
                "uploads", f"<ul>{links}</ul>"))
        if path.startswith("/uploads/") and method == "GET":
            name = unquote(path[len("/uploads/"):])
            with state.lock:
                data = state.uploads.get(name)
            if data is None:
                return self._send(404, _page("missing", ""))
            # Served inline as an SVG document, no CSP, no
            # attachment disposition: script in the file runs.
            return self._send(
                200, data, "image/svg+xml",
                {"Content-Disposition": f'inline; filename="{name}"'})
        return self._send(404, _page("not found", "<p>404</p>"))

    def _reflect(self, path: str, value: str) -> None:
        if path == "/reflect/html":
            body = f"<p>hello {value}</p>"
        elif path == "/reflect/attr-dq":
            body = f'<input type="text" value="{value}">'
        elif path == "/reflect/attr-sq":
            body = f"<input type='text' value='{value}'>"
        elif path == "/reflect/script":
            body = f'<script>var q = "{value}";</script>'
        elif path == "/reflect/textarea":
            body = f"<textarea>{value}</textarea>"
        elif path == "/reflect/escaped":
            body = f"<p>hello {_esc(value)}</p>"
        else:
            return self._send(404, _page("not found", ""))
        return self._send(200, _page("reflect", body))

    def _hard(self, path: str, value: str) -> None:
        if path == "/hard/keyword":
            filtered = value
            for keyword in _KEYWORDS:
                filtered = filtered.replace(keyword, "")
            return self._send(200, _page(
                "keyword filter", f"<p>hello {filtered}</p>"))
        if path == "/hard/encoded":
            return self._send(200, _page(
                "encoded", f"<p>hello {_esc(value)}</p>"))
        if path == "/hard/csp":
            return self._send(
                200, _page("csp", f"<p>hello {value}</p>"),
                headers={
                    "Content-Security-Policy":
                        "default-src 'none'; script-src 'none'; "
                        "object-src 'none'; base-uri 'none'"})
        return self._send(404, _page("not found", ""))

    def _api(self, path: str, method: str) -> None:
        state = self.state
        field_name = "comment" if path.endswith("comments") else "note"
        items = (state.api_comments if field_name == "comment"
                 else state.api_notes)
        if method == "GET":
            with state.lock:
                return self._send_json(200, list(items))
        if method == "POST":
            payload = self._json_body()
            value = str(payload.get(field_name) or "")
            if field_name == "note":
                # Sanitized negative: tags stripped on store.
                value = re.sub(r"<[^>]*>", "", value)
            with state.lock:
                item = {"id": state.next_id(), field_name: value}
                items.append(item)
            return self._send_json(201, item)
        return self._send_json(405, {"error": "method"})

    def _api_delete(self, path: str, method: str) -> None:
        if method != "DELETE":
            return self._send_json(405, {"error": "method"})
        state = self.state
        collection, _, raw_id = path.rpartition("/")
        items = (state.api_comments
                 if collection.endswith("comments")
                 else state.api_notes)
        with state.lock:
            items[:] = [i for i in items
                        if str(i.get("id")) != raw_id]
        return self._send(204, b"", "application/json")

    def _graphql(self, method: str,
                 query_params: dict[str, str]) -> None:
        state = self.state
        if method == "GET" and not query_params.get("query"):
            return self._send(200, _page(
                "graphql",
                "<p>POST /graphql with a JSON body "
                '{"query": "...", "variables": {...}}</p>'
                '<p><a href="/graphql/posts">posts</a></p>'))
        if method == "GET":
            query = query_params.get("query", "")
            variables: dict[str, Any] = {}
            raw_vars = query_params.get("variables")
            if raw_vars:
                try:
                    variables = json.loads(raw_vars)
                except ValueError:
                    variables = {}
        else:
            content_type = self.headers.get("Content-Type", "")
            if "application/json" in content_type:
                payload = self._json_body()
                query = str(payload.get("query") or "")
                variables = payload.get("variables") or {}
                if not isinstance(variables, dict):
                    variables = {}
            elif "application/graphql" in content_type:
                query = self._read_body().decode(
                    "utf-8", errors="replace")
                variables = {}
            else:
                form = self._form()
                query = form.get("query", "")
                variables = {}
                if form.get("variables"):
                    try:
                        variables = json.loads(form["variables"])
                    except ValueError:
                        variables = {}
        if "__schema" in query:
            return self._send_json(
                200, {"data": {"__schema": _graphql_schema()}})
        if "__type" in query:
            name = _graphql_string_arg(query, ("name",)) or ""
            for type_def in _graphql_schema()["types"]:
                if type_def["name"] == name:
                    return self._send_json(
                        200, {"data": {"__type": type_def}})
            return self._send_json(200, {"data": {"__type": None}})
        if "mutation" in query or "createPost" in query:
            content = None
            for key in ("content", "title", "body", "message",
                        "name"):
                if isinstance(variables.get(key), str):
                    content = variables[key]
                    break
                nested = variables.get("input")
                if isinstance(nested, dict) and isinstance(
                        nested.get(key), str):
                    content = nested[key]
                    break
            if content is None:
                content = _graphql_string_arg(
                    query,
                    ("content", "title", "body", "message", "name"))
            if content is None:
                return self._send_json(200, {
                    "data": None,
                    "errors": [{"message":
                                "createPost requires content"}]})
            with state.lock:
                post = {"id": state.next_id(), "content": content}
                state.graphql_posts.append(post)
            return self._send_json(
                200, {"data": {"createPost": post}})
        if "posts" in query:
            with state.lock:
                posts = list(state.graphql_posts)
            return self._send_json(200, {"data": {"posts": posts}})
        return self._send_json(200, {
            "data": None,
            "errors": [{"message": "unsupported operation"}]})

    def _upload(self, method: str,
                query_params: dict[str, str]) -> None:
        state = self.state
        if method == "GET":
            return self._send(200, _page(
                "upload",
                '<form action="/upload" method="post" '
                'enctype="multipart/form-data">'
                '<input type="file" name="file" accept=".svg">'
                '<input type="submit" value="upload"></form>'
                '<p><a href="/uploads">uploads</a></p>'))
        if method != "POST":
            return self._send(405, _page("method", ""))
        content_type = self.headers.get("Content-Type", "")
        body = self._read_body()
        filename = ""
        data = b""
        if "multipart/form-data" in content_type:
            for part in _parse_multipart(body, content_type):
                if part["filename"]:
                    filename = str(part["filename"])
                    data = part["data"]
                    break
            if not filename:
                return self._send(400, _page(
                    "upload", "<p>no file part</p>"))
        else:
            filename = query_params.get("filename", "upload.svg")
            data = body
        name = re.sub(r"[^A-Za-z0-9._-]", "_",
                      filename.rsplit("/", 1)[-1].rsplit("\\", 1)[-1])
        if not name or name in (".", ".."):
            name = "upload.svg"
        if "." not in name:
            name += ".svg"
        with state.lock:
            candidate = name
            counter = 2
            while candidate in state.uploads:
                stem, dot, ext = name.rpartition(".")
                candidate = f"{stem}-{counter}{dot}{ext}"
                counter += 1
            state.uploads[candidate] = data
        return self._send(200, _page(
            "uploaded",
            f'<p>stored <a href="/uploads/{_esc(candidate)}">'
            f"{_esc(candidate)}</a></p>"))


class EvalTarget:
    """The labeled local target. Context manager friendly."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.state = _TargetState()
        handler = type("BoundTargetHandler", (_TargetHandler,),
                       {"state": self.state})
        self._server = ThreadingHTTPServer((host, port), handler)
        self._thread: threading.Thread | None = None
        bound_host, bound_port = self._server.server_address[:2]
        host_text = (bound_host.decode("ascii")
                     if isinstance(bound_host, bytes) else str(bound_host))
        self.base_url = f"http://{host_text}:{bound_port}"

    @property
    def admin_url(self) -> str:
        return self.base_url + "/admin/blind"

    def start(self) -> "EvalTarget":
        self._thread = threading.Thread(
            target=self._server.serve_forever, daemon=True,
            name="lasr-xss-eval-target")
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def reset(self) -> None:
        self.state.reset()

    def __enter__(self) -> "EvalTarget":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Eval runner, reports, CLI
# ---------------------------------------------------------------------------

Runner = Callable[[dict[str, Any]], dict[str, Any]]
VictimHook = Callable[[str], Any]


def run_eval(runner: Runner, *,
             out_dir: str | Path = "lasr-xss-eval-out",
             victim_hook: VictimHook | None = None,
             victim_interval: float = 1.0,
             blind_wait: float = 25.0,
             juice_shop_url: str | None = None,
             config_extra: dict[str, Any] | None = None
             ) -> dict[str, Any]:
    """Run the scanner against the local target and score it.

    ``runner`` receives scanner config kwargs and returns the
    scanner report dict. The victim thread visits the blind admin
    page every ``victim_interval`` seconds for the whole run (the
    blind lane plants last and then waits, so the victim must
    still be visiting at the end). With ``juice_shop_url`` the
    runner is called a second time with DOM-only kwargs and the
    external case is scored separately under ``external``.
    """
    target = EvalTarget().start()
    victim = VictimSimulator()
    hook: VictimHook = victim_hook or victim.visit
    stop = threading.Event()
    visits = {"count": 0, "errors": 0}

    def victim_loop() -> None:
        while not stop.is_set():
            try:
                hook(target.admin_url)
                visits["count"] += 1
            except Exception:
                visits["errors"] += 1
            stop.wait(victim_interval)

    thread = threading.Thread(target=victim_loop, daemon=True,
                              name="lasr-xss-eval-victim")
    try:
        kwargs = scanner_config_kwargs(
            target.base_url, oob_port=free_port(), out_dir=out_dir,
            blind_wait=blind_wait, extra=config_extra)
        thread.start()
        started = time.monotonic()
        report = runner(kwargs)
        duration = round(time.monotonic() - started, 3)
    finally:
        stop.set()
        thread.join(timeout=5)
        target.stop()

    result = score_report(report, CASES, duration_seconds=duration)
    result.update({
        "tool": "lasr xss-eval",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": "local labeled target (127.0.0.1, ephemeral)",
        "victim": {
            "hook": "custom" if victim_hook else "stdlib-simulator",
            "visits": visits["count"],
            "errors": visits["errors"],
            "callbacks_fired": len(victim.fired),
        },
        "scanner_report": report,
    })
    if juice_shop_url:
        juice_kwargs = juice_config_kwargs(juice_shop_url,
                                           out_dir=out_dir)
        juice_started = time.monotonic()
        juice_report = runner(juice_kwargs)
        juice_duration = round(time.monotonic() - juice_started, 3)
        external = score_report(
            juice_report, (juice_shop_case(juice_shop_url),),
            duration_seconds=juice_duration)
        external["url"] = juice_shop_url
        result["external"] = external
    return result


def _fmt_metric(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def render_eval_markdown(result: dict[str, Any]) -> str:
    lines = ["# LASR XSS eval (ground truth)", ""]
    if result.get("generated_at"):
        lines.append(f"- Generated: {result['generated_at']}")
    if result.get("target"):
        lines.append(f"- Target: {result['target']}")
    lines.append(
        f"- Duration: {result.get('duration_seconds')}s, "
        f"requests: {result.get('requests')}, "
        f"browser confirms: {result.get('browser_confirms')}, "
        f"browser navigations: {result.get('browser_navigations')}")
    lines.append(
        f"- Confirmed: {result.get('confirmed_count')}, "
        f"suspect: {result.get('suspect_count')} (suspect is not a "
        f"detection), reflected: {result.get('reflected_count')}, "
        f"false confirmed: {result.get('false_confirmed_count')}")
    victim = result.get("victim") or {}
    if victim:
        lines.append(
            f"- Blind victim: hook={victim.get('hook')} "
            f"visits={victim.get('visits')} "
            f"errors={victim.get('errors')} "
            f"callbacks_fired={victim.get('callbacks_fired')}")
    lines.append("")
    for tier in ("core", "hard", "external"):
        metrics = (result.get("tiers") or {}).get(tier)
        if metrics is None and tier == "external":
            external = result.get("external") or {}
            metrics = (external.get("tiers") or {}).get("external")
        if metrics is None:
            continue
        lines.append(
            f"- {tier}: TP={metrics['tp']} FP={metrics['fp']} "
            f"FN={metrics['fn']} TN={metrics['tn']} "
            f"unmatched={metrics['unmatched_confirmed']} "
            f"precision={_fmt_metric(metrics['precision'])} "
            f"recall={_fmt_metric(metrics['recall'])} "
            f"F1={_fmt_metric(metrics['f1'])}")
    lines += ["", "## Cases", "",
              "| Case | Tier | Type | Expected | Outcome | "
              "Suspect | Reflected | Discovery |",
              "|---|---|---|---|---|---|---|---|"]
    for row in result.get("cases") or []:
        lines.append(
            f"| {row['id']} | {row['tier']} | {row['type']} | "
            f"{'confirmed' if row['expected'] else 'clean'} | "
            f"{row['outcome']} | {row['suspect']} | "
            f"{row['reflected']} | {row['discovery']} |")
    external = result.get("external")
    if external:
        lines += ["", f"## External ({external.get('url')})", "",
                  "| Case | Expected | Outcome |",
                  "|---|---|---|"]
        for row in external.get("cases") or []:
            lines.append(
                f"| {row['id']} | "
                f"{'confirmed' if row['expected'] else 'clean'} | "
                f"{row['outcome']} |")
    false_confirmed = result.get("false_confirmed") or []
    if false_confirmed:
        lines += ["", "## False confirmed (matched no case)", ""]
        for finding in false_confirmed:
            lines.append(
                f"- {finding.get('type')} {finding.get('parameter')} "
                f"at {finding.get('url')} "
                f"({finding.get('payload_name')})")
    lines.append("")
    lines.append(
        "Notes: core metrics are the headline; hard tier is "
        "reported separately and never merged into core. Suspect "
        "findings are recorded per case but count as neither TP "
        "nor FP. Unmatched confirmed findings count against core "
        "precision.")
    lines.append("")
    return "\n".join(lines)


def write_eval_reports(result: dict[str, Any],
                       out_dir: str | Path) -> tuple[Path, Path]:
    """Write xss-eval.json and xss-eval.md (scanner report omitted)."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    public = {k: v for k, v in result.items()
              if k != "scanner_report"}
    json_path = out / "xss-eval.json"
    md_path = out / "xss-eval.md"
    json_path.write_text(
        json.dumps(public, indent=2, sort_keys=True, default=str),
        encoding="utf-8")
    md_path.write_text(render_eval_markdown(result),
                       encoding="utf-8")
    return json_path, md_path


def main(argv: list[str] | None = None) -> int:
    """Standalone helpers: list cases, compare two eval JSON files.

    Running the scanner itself stays with the coordinator CLI,
    which owns scanner construction.
    """
    parser = argparse.ArgumentParser(prog="lasr xss-eval")
    parser.add_argument("--list-cases", action="store_true",
                        help="print the labeled case registry as JSON")
    parser.add_argument("--compare", nargs=2,
                        metavar=("CURRENT", "BASELINE"),
                        help="compare two xss-eval.json files; exit "
                             "nonzero on a regression flip")
    args = parser.parse_args(argv)
    if args.list_cases:
        print(json.dumps([case.public() for case in CASES],
                         indent=2))
        return 0
    if args.compare:
        current = json.loads(
            Path(args.compare[0]).read_text(encoding="utf-8"))
        baseline = json.loads(
            Path(args.compare[1]).read_text(encoding="utf-8"))
        comparison = compare_evals(current, baseline)
        print(json.dumps(comparison, indent=2))
        return compare_exit_code(comparison)
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
