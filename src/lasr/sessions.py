"""Reconstruct resumable hunt state from the append-only event store.

The event log is the source of truth: intents, blackboard entries, findings,
counters, and single-mode messages are replayed for one run id. Resume does
not trust any side file and never rewrites earlier events.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import urllib.parse
from typing import Any, Callable, Sequence

from .store import EventStore


def _all_events(store: EventStore) -> list[Any]:
    events: list[Any] = []
    after = 0
    while True:
        batch = store.list_events(after_seq=after, limit=1000)
        if not batch:
            break
        events.extend(batch)
        after = batch[-1].seq
    return events


def _strip_run_id(payload: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in payload.items() if key != "run_id"}

def _synthesize_dangling_tool_results(
        messages: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Close assistant tool_calls that have no matching tool result.

    A crash can leave the last assistant message with tool_calls but no tool
    message. Providers reject that split exchange, and replaying the call is
    unsafe because the request may already have run. Synthesize an explicit
    unknown-outcome result instead.
    """
    rebuilt: list[dict[str, Any]] = []
    dangling: list[str] = []
    index = 0
    while index < len(messages):
        message = messages[index]
        rebuilt.append(message)
        if message.get("role") != "assistant" or not message.get("tool_calls"):
            index += 1
            continue
        seen: set[str] = set()
        cursor = index + 1
        while cursor < len(messages) and messages[cursor].get("role") == "tool":
            seen.add(str(messages[cursor].get("tool_call_id") or ""))
            rebuilt.append(messages[cursor])
            cursor += 1
        for call in message.get("tool_calls") or []:
            call_id = str(call.get("id") or "")
            if not call_id or call_id in seen:
                continue
            name = str(((call.get("function") or {}).get("name")) or "")
            rebuilt.append({
                "role": "tool", "tool_call_id": call_id,
                "content": json.dumps({
                    "error": "interrupted_unknown_outcome",
                    "status": "unknown", "tool": name,
                    "message": ("tool call was interrupted before a result "
                                "was recorded; do not assume it did not run"),
                })})
            dangling.append(call_id)
        index = cursor
    return rebuilt, dangling


def list_runs(store: EventStore) -> list[dict[str, Any]]:
    """Summarize hunt runs present in the store, newest first."""
    runs: dict[str, dict[str, Any]] = {}
    for event in _all_events(store):
        payload = event.payload or {}
        run_id = payload.get("run_id")
        if not run_id:
            continue
        entry = runs.setdefault(run_id, {
            "run_id": run_id, "mode": "", "goal": "", "target": None,
            "status": "interrupted", "resumed": False, "events": 0})
        entry["events"] += 1
        if event.event_type == "hunt.started" and not entry["goal"]:
            entry["mode"] = payload.get("mode") or ("single" if "planner_model" not in payload else "team")
            entry["goal"] = str(payload.get("goal") or "")
            entry["target"] = payload.get("target")
        elif event.event_type == "hunt.resumed":
            entry["resumed"] = True
            entry["status"] = "running"
        elif event.event_type == "hunt.summary":
            entry["status"] = str(payload.get("status") or entry["status"])
    return sorted(runs.values(), key=lambda item: item["run_id"], reverse=True)


def load_run_state(store: EventStore, run_id: str | None = None) -> dict[str, Any]:
    """Replay one hunt run into a resumable state dictionary."""
    events = _all_events(store)
    if run_id is None:
        for event in reversed(events):
            payload = event.payload or {}
            if event.event_type in {"hunt.started", "hunt.summary"} and payload.get("run_id"):
                run_id = str(payload["run_id"])
                break
    if not run_id:
        raise ValueError("no hunt run found in the database")
    run_events = [event for event in events
                  if (event.payload or {}).get("run_id") == run_id]
    if not run_events:
        raise ValueError(f"run not found: {run_id}")

    started: dict[str, Any] = {}
    summary: dict[str, Any] = {}
    manifest: dict[str, Any] = {}
    manifest_warnings: list[str] = []
    intents: dict[str, dict[str, Any]] = {}
    notes: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    held: list[dict[str, Any]] = []
    duplicates = 0
    messages: list[dict[str, Any]] = []
    llm_calls = 0
    tool_calls = 0
    input_tokens = 0
    output_tokens = 0
    usage_estimated = False

    for event in run_events:
        payload = event.payload or {}
        kind = event.event_type
        if kind == "hunt.started" and not started:
            started = dict(payload)
        elif kind == "hunt.summary":
            summary = dict(payload)
        elif kind == "hunt.manifest":
            manifest = _strip_run_id(payload)
            manifest_warnings = [str(code) for code in payload.get("warnings") or []]
        elif kind == "hunt.intent_created":
            raw = _strip_run_id(payload)
            intents[str(raw.get("id"))] = {
                "id": str(raw.get("id") or ""),
                "title": str(raw.get("title") or ""),
                "instruction": str(raw.get("instruction") or ""),
                "reason": str(raw.get("reason") or ""),
                "skill": str(raw.get("skill") or ""),
                "specialist": str(raw.get("specialist") or ""),
                "depends_on": list(raw.get("depends_on") or []),
                "blocked_reason": str(raw.get("blocked_reason") or ""),
                "status": "pending", "attempts": 0, "facts_written": 0,
                "result_summary": "", "error": "",
            }
        elif kind == "hunt.intent_claimed":
            intent = intents.get(str(payload.get("intent_id")))
            if intent is not None:
                intent["status"] = "running"
                intent["attempts"] = max(intent["attempts"],
                                         int(payload.get("attempt") or 0))
        elif kind in {"hunt.intent_completed", "hunt.intent_requeued",
                      "hunt.intent_failed"}:
            intent = intents.get(str(payload.get("intent_id")))
            if intent is not None:
                intent["status"] = str(payload.get("status") or intent["status"])
                intent["attempts"] = max(intent["attempts"],
                                         int(payload.get("attempt") or 0))
                intent["facts_written"] = int(payload.get("facts_written") or 0)
                if payload.get("result_summary") is not None:
                    intent["result_summary"] = str(payload.get("result_summary") or "")
                if payload.get("error") is not None:
                    intent["error"] = str(payload.get("error") or "")
        elif kind == "hunt.intent_blocked":
            intent = intents.get(str(payload.get("intent_id")))
            if intent is not None:
                intent["status"] = "blocked"
                intent["blocked_reason"] = str(payload.get("blocked_reason") or "")
                intent["result_summary"] = intent["blocked_reason"]
        elif kind == "hunt.worker_error":
            intent = intents.get(str(payload.get("intent_id")))
            if intent is not None:
                intent["error"] = str(payload.get("error") or "")
                intent["facts_written"] = int(payload.get("facts_written") or 0)
        elif kind in {"hunt.note", "hunt.fact", "hunt.hint", "hunt.reason"}:
            notes.append(_strip_run_id(payload))
        elif kind == "hunt.finding":
            finding = _strip_run_id(payload)
            if finding.get("status") == "confirmed":
                findings.append(finding)
            else:
                held.append(finding)
        elif kind == "hunt.finding_upgraded":
            duplicate = _strip_run_id(payload)
            existing_id = duplicate.get("duplicate_of")
            for index, item in enumerate(held):
                if item.get("id") == existing_id:
                    upgraded = held.pop(index)
                    for key, value in duplicate.items():
                        if key not in {"id", "duplicate_of", "run_id"}:
                            upgraded[key] = value
                    upgraded["status"] = "confirmed"
                    upgraded.pop("held_reason", None)
                    findings.append(upgraded)
                    break
        elif kind == "finding.reviewed":
            fid = str(payload.get("finding_id") or "")
            verdict = str(payload.get("verdict") or "")
            for index, item in enumerate(list(findings)):
                if str(item.get("id") or "") != fid:
                    continue
                if verdict in {"downgrade_held", "reject"}:
                    moved = findings.pop(index)
                    moved["status"] = "held"
                    reasons = payload.get("reasons") or []
                    moved["held_reason"] = (
                        "reviewer: " + ", ".join(str(r) for r in reasons))[:500]
                    held.append(moved)
                elif verdict == "uphold":
                    item["proof_level"] = 4
                break
        elif kind == "honeypot.findings_quarantined":
            intent_id = str(payload.get("intent_id") or "")
            reason = str(payload.get("reason") or "suspected decoy")
            for index in range(len(findings) - 1, -1, -1):
                item = findings[index]
                if intent_id and str(item.get("intent_id") or "") == intent_id:
                    moved = findings.pop(index)
                    moved["status"] = "suspected_decoy"
                    moved["held_reason"] = reason[:500]
                    held.append(moved)
        elif kind == "hunt.finding_duplicate":
            duplicates += 1
        elif kind == "hunt.message":
            message = payload.get("message")
            if isinstance(message, dict):
                messages.append(message)
        elif kind == "hunt.llm_call":
            llm_calls += 1
            input_tokens += int(payload.get("input_tokens") or 0)
            output_tokens += int(payload.get("output_tokens") or 0)
            usage_estimated = usage_estimated or bool(payload.get("usage_estimated"))
        elif kind == "hunt.tool_call":
            tool_calls += 1

    for intent in intents.values():
        if intent["status"] == "running":
            intent["status"] = "pending"

    if summary:
        counters = {
            "steps": int(summary.get("steps") or 0),
            "llm_calls": int(summary.get("llm_calls") or 0),
            "tool_calls": int(summary.get("tool_calls") or 0),
            "input_tokens": int(summary.get("input_tokens") or 0),
            "output_tokens": int(summary.get("output_tokens") or 0),
            "usage_estimated": bool(summary.get("usage_estimated")),
            "rounds": int(summary.get("rounds") or 0),
        }
    else:
        counters = {
            "steps": llm_calls, "llm_calls": llm_calls,
            "tool_calls": tool_calls, "input_tokens": input_tokens,
            "output_tokens": output_tokens, "usage_estimated": usage_estimated,
            "rounds": 0,
        }

    mode = str(started.get("mode") or "team")
    if "mode" not in started:
        mode = "single" if "planner_model" not in started else "team"
    messages, dangling_tool_calls = _synthesize_dangling_tool_results(messages)
    return {
        "run_id": run_id,
        "mode": mode,
        "goal": str(started.get("goal") or summary.get("goal") or ""),
        "target": started.get("target", summary.get("target")),
        "scope": list(started.get("scope") or summary.get("scope") or []),
        "workspace": started.get("workspace") or summary.get("workspace"),
        "identify": started.get("identify") or "X-Bug-Bounty: Ini-Amin",
        "status": str(summary.get("status") or "interrupted"),
        "resumable": True,
        "intents": list(intents.values()),
        "notes": notes,
        "findings": findings,
        "held_findings": held,
        "duplicate_findings": duplicates,
        "messages": messages,
        "dangling_tool_calls": dangling_tool_calls,
        "counters": counters,
        "per_role": dict(summary.get("per_role") or {}),
        "summary": summary,
        "manifest": manifest,
        "manifest_warnings": manifest_warnings,
    }


_DEFAULT_AUTH_HEADER_PATTERNS: tuple[str, ...] = (
    "authorization",
    "x-auth-token",
    "x-api-key",
    "x-csrf-token",
    "x-xsrf-token",
)


def _compile_header_matcher(
    patterns: Sequence[str] | str | None,
) -> Callable[[str], bool]:
    if patterns is None:
        raw_list = list(_DEFAULT_AUTH_HEADER_PATTERNS)
    elif isinstance(patterns, str):
        raw_list = [p.strip() for p in patterns.split(",") if p.strip()]
    else:
        raw_list = [str(p).strip() for p in patterns if str(p).strip()]
    if not raw_list:
        return lambda _name: False
    compiled: list[re.Pattern[str]] = []
    exact: set[str] = set()
    for pat in raw_list:
        low = pat.lower()
        if any(ch in low for ch in ("*", "?", "[", "^", "$", "|", "(", ")")):
            try:
                compiled.append(re.compile(low, re.IGNORECASE))
            except re.error:
                exact.add(low)
        else:
            exact.add(low)

    def _matches(header_name: str) -> bool:
        low = header_name.strip().lower()
        if not low:
            return False
        if low in exact:
            return True
        return any(rx.search(low) is not None for rx in compiled)

    return _matches


def _default_headed_capture(
    url: str,
    *,
    proxy_url: str | None = None,
    wait_fn: Callable[[str], Any] | None = None,
    capture_auth_headers: Sequence[str] | str | None = None,
    wait_for_host: str | None = None,
    wait_for_url: str | None = None,
    wait_for_cookie: str | None = None,
    wait_for_header: str | None = None,
    timeout_seconds: float = 180.0,
    non_interactive: bool = False,
    block_urls: Sequence[str] | None = None,
    persist_profile: str | Path | None = None,
    user_agent: str | None = None,
    turnstile_retries: int = 2,
) -> dict[str, Any]:
    """Open headed Camoufox for login/MFA, intercept SPA auth headers, return storageState."""
    import sys
    import time
    from .browser import BrowserUnavailable, INSTALL_HINT, _ensure_b85_compat

    _ensure_b85_compat()
    try:
        from camoufox.sync_api import Camoufox
    except ImportError as exc:
        raise BrowserUnavailable(INSTALL_HINT) from exc

    launch: dict[str, Any] = {"headless": False, "humanize": True}
    if proxy_url:
        launch["proxy"] = {"server": proxy_url}
    if user_agent:
        # Keep navigator.userAgent and headers consistent inside Camoufox's
        # CAMOU_CONFIG; also persisted to the session for HTTP replay.
        camou_cfg = dict(launch.get("config") or {})
        camou_cfg["navigator.userAgent"] = str(user_agent)
        camou_cfg["headers.User-Agent"] = str(user_agent)
        launch["config"] = camou_cfg
        launch["i_know_what_im_doing"] = True
    if persist_profile:
        profile_dir = Path(persist_profile).expanduser()
        profile_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(profile_dir, 0o700)
        except OSError:
            pass
        launch["persistent_context"] = True
        launch["user_data_dir"] = str(profile_dir)
    block_patterns = [str(p or "").strip() for p in (block_urls or ())
                      if str(p or "").strip()]

    header_matches = _compile_header_matcher(capture_auth_headers)
    captured_headers: dict[str, str] = {}
    captured_header_hosts: dict[str, str] = {}
    target_host = (urllib.parse.urlsplit(url).hostname or "").lower()
    want_host = str(wait_for_host or "").strip().lower()
    want_url = str(wait_for_url or "").strip()
    want_cookie = str(wait_for_cookie or "").strip()
    want_header = str(wait_for_header or "").strip().lower()
    has_poll_condition = bool(want_host or want_url or want_cookie or want_header)
    poll_mode = bool(
        has_poll_condition
        or non_interactive
        or (wait_fn is None and not sys.stdin.isatty())
    )
    deadline = time.monotonic() + max(5.0, min(float(timeout_seconds or 180.0), 900.0))

    def _attach_listener(pg: Any) -> None:
        def _on_request(req: Any) -> None:
            try:
                rurl = str(getattr(req, "url", "") or "")
                rhost = (urllib.parse.urlsplit(rurl).hostname or "").lower()
                if want_host and rhost != want_host and not rhost.endswith("." + want_host):
                    if target_host and rhost != target_host and not rhost.endswith("." + target_host):
                        return
                hdrs = getattr(req, "headers", None)
                if callable(hdrs):
                    hdrs = hdrs()
                if not isinstance(hdrs, dict):
                    return
                for hk, hv in hdrs.items():
                    if not header_matches(str(hk)):
                        continue
                    val = str(hv or "").strip()
                    if not val:
                        continue
                    # Normalize canonical header casing while preserving latest non-empty value
                    canon = (
                        "Authorization" if str(hk).lower() == "authorization"
                        else str(hk)
                    )
                    captured_headers[canon] = val
                    captured_header_hosts[canon] = rhost
            except Exception:
                pass
        try:
            pg.on("request", _on_request)
        except Exception:
            pass

    def _close_blank_tabs(pg_target: Any) -> None:
        # Camoufox sometimes opens an empty "New Tab" on top of the login page.
        try:
            for other_pg in list(getattr(context, "pages", []) or []):
                if other_pg is pg_target:
                    continue
                if str(getattr(other_pg, "url", "") or "") in (
                        "about:blank", "about:newtab", "about:home"):
                    other_pg.close()
        except Exception:
            pass

    with Camoufox(**launch) as browser:
        b_any: Any = browser
        owns_ctx = hasattr(b_any, "new_context")
        context = b_any.new_context() if owns_ctx else b_any
        try:
            try:
                context.on("page", _attach_listener)
            except Exception:
                pass
            if block_patterns:
                import fnmatch

                def _route(route: Any) -> None:
                    req_url = str(route.request.url or "")
                    if any(fnmatch.fnmatch(req_url, pattern)
                           for pattern in block_patterns):
                        try:
                            route.abort()
                        except Exception:
                            pass
                    else:
                        try:
                            route.continue_()
                        except Exception:
                            pass

                try:
                    context.route("**/*", _route)
                except Exception:
                    pass
            page = context.new_page()
            _attach_listener(page)
            page.goto(url, wait_until="domcontentloaded", timeout=60_000)
            _close_blank_tabs(page)
            turnstile_reload_attempts = 0
            last_turnstile_check = 0.0

            completed_reason = "operator_confirmed"
            if poll_mode:
                completed_reason = "timeout"
                while time.monotonic() < deadline:
                    try:
                        cur_url = str(getattr(page, "url", "") or "")
                        cur_host = (urllib.parse.urlsplit(cur_url).hostname or "").lower()
                    except Exception:
                        cur_url, cur_host = "", ""
                    conds_met: list[bool] = []
                    if want_host:
                        conds_met.append(
                            cur_host == want_host or cur_host.endswith("." + want_host)
                        )
                    if want_url:
                        conds_met.append(want_url in cur_url)
                    if want_header:
                        conds_met.append(
                            any(k.lower() == want_header for k in captured_headers)
                        )
                    if want_cookie:
                        try:
                            cur_state: Any = context.storage_state()
                            c_names = {
                                str(c.get("name") or "")
                                for c in (cur_state.get("cookies") or ())
                                if isinstance(c, dict)
                            }
                        except Exception:
                            c_names = set()
                        conds_met.append(want_cookie in c_names)
                    if conds_met and all(conds_met):
                        completed_reason = "condition_met"
                        # Brief settle so SPA post-login XHRs emit Authorization headers
                        try:
                            page.wait_for_timeout(1500)
                        except Exception:
                            time.sleep(1.5)
                        break
                    if not has_poll_condition and captured_headers:
                        completed_reason = "auth_header_captured"
                        break
                    # Cloudflare Turnstile occasionally fails to load on the
                    # first render ("Could not load the verification...").
                    # Reload at most turnstile_retries times instead of
                    # idling until the capture timeout.
                    try:
                        body_text = (page.evaluate(
                            "() => document.body ? document.body.innerText : ''")
                            or "").lower()
                    except Exception:
                        body_text = ""
                    if ("could not load the verification" in body_text
                            or "verification failed" in body_text):
                        now_mono = time.monotonic()
                        if (turnstile_reload_attempts < max(
                                0, int(turnstile_retries))
                                and now_mono - last_turnstile_check > 4.0):
                            last_turnstile_check = now_mono
                            turnstile_reload_attempts += 1
                            try:
                                page.reload(wait_until="domcontentloaded",
                                            timeout=60_000)
                                _close_blank_tabs(page)
                            except Exception:
                                pass
                    try:
                        page.wait_for_timeout(500)
                    except Exception:
                        time.sleep(0.5)
            else:
                prompt_fn = wait_fn or input
                try:
                    prompt_fn(
                        "Complete login/MFA in the browser window, then press Enter "
                        "to save the authenticated session..."
                    )
                except EOFError:
                    completed_reason = "stdin_eof"
            state: Any = context.storage_state()
            out_state = dict(state) if isinstance(state, dict) else {"cookies": [], "origins": []}
            if captured_headers:
                out_state["lasr_auth_headers"] = dict(captured_headers)
            # Persist the effective UA so observe_http replays with the same
            # fingerprint as the browser session (Cloudflare/Cloze UA binding).
            active_ua = ""
            try:
                active_ua = str(page.evaluate(
                    "() => navigator.userAgent || ''") or "").strip()
            except Exception:
                active_ua = str(user_agent or "")
            if active_ua:
                out_state["lasr_user_agent"] = active_ua[:512]
            out_state["lasr_capture_meta"] = {
                "completed_reason": completed_reason,
                "final_url": str(getattr(page, "url", "") or ""),
                "captured_header_hosts": dict(captured_header_hosts),
                "turnstile_reloads": turnstile_reload_attempts,
                "blocked_url_patterns": list(block_patterns),
                "persistent_profile": str(persist_profile or "")
                if persist_profile else "",
            }
            return out_state
        finally:
            if owns_ctx:
                try:
                    context.close()
                except Exception:
                    pass


def capture_interactive_session(
    *,
    url: str,
    session_id: str = "default",
    out_path: str | Path | None = None,
    db_path: str | Path | None = None,
    run_id: str | None = None,
    proxy_url: str | None = None,
    capture_auth_headers: Sequence[str] | str | None = None,
    wait_for_host: str | None = None,
    wait_for_url: str | None = None,
    wait_for_cookie: str | None = None,
    wait_for_header: str | None = None,
    timeout_seconds: float = 180.0,
    non_interactive: bool = False,
    block_urls: Sequence[str] | None = None,
    persist_profile: str | Path | None = None,
    user_agent: str | None = None,
    turnstile_retries: int = 2,
    capture_fn: Callable[..., dict[str, Any]] | None = None,
    wait_fn: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Capture an authenticated browser session (cookies + localStorage + SPA auth headers).

    Supports both interactive Enter confirmation and non-interactive polling
    (``wait_for_host`` / ``wait_for_url`` / ``wait_for_cookie`` /
    ``wait_for_header`` / ``non_interactive=True``) so background shells never
    crash on stdin EOF. Returns sanitized metadata only; never prints raw
    cookie or token values.
    """
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("url must be an absolute http(s) URL")
    sid = str(session_id or "default").strip()
    if not sid:
        raise ValueError("session_id must be non-empty")

    runner = capture_fn or _default_headed_capture
    runner_kwargs: dict[str, Any] = {"proxy_url": proxy_url, "wait_fn": wait_fn}
    if capture_fn is None:
        runner_kwargs.update({
            "capture_auth_headers": capture_auth_headers,
            "wait_for_host": wait_for_host,
            "wait_for_url": wait_for_url,
            "wait_for_cookie": wait_for_cookie,
            "wait_for_header": wait_for_header,
            "timeout_seconds": timeout_seconds,
            "non_interactive": non_interactive,
            "block_urls": block_urls,
            "persist_profile": persist_profile,
            "user_agent": user_agent,
            "turnstile_retries": turnstile_retries,
        })
    state = runner(str(url).strip(), **runner_kwargs)
    if not isinstance(state, dict):
        raise ValueError("capture backend did not return a storageState object")
    cookies = [c for c in (state.get("cookies") or []) if isinstance(c, dict)]
    origins = [o for o in (state.get("origins") or []) if isinstance(o, dict)]
    auth_headers = (
        dict(state.get("lasr_auth_headers") or {})
        if isinstance(state.get("lasr_auth_headers"), dict) else {}
    )
    cap_meta = (
        dict(state.get("lasr_capture_meta") or {})
        if isinstance(state.get("lasr_capture_meta"), dict) else {}
    )
    ls_keys: list[str] = []
    for origin in origins:
        for item in origin.get("localStorage") or ():
            if isinstance(item, dict) and item.get("name"):
                ls_keys.append(str(item["name"]))

    saved_file = ""
    if out_path is not None and str(out_path).strip():
        target = Path(out_path).expanduser()
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        payload = json.dumps(state, indent=2, sort_keys=True) + "\n"
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        saved_file = str(target)

    imported_summary: dict[str, Any] | None = None
    if db_path is not None and str(db_path).strip() and run_id and str(run_id).strip():
        from .harness import HarnessAdapter
        store = EventStore(str(db_path))
        try:
            adapter = HarnessAdapter(store)
            try:
                imported_summary = adapter.import_session(
                    run_id=str(run_id).strip(),
                    session_id=sid,
                    storage_state=state,
                    headers=auth_headers or None,
                    user_agent=str(state.get("lasr_user_agent") or "").strip()
                    or None,
                )
            finally:
                adapter.close()
        finally:
            store.close()

    return {
        "session_id": sid,
        "url": f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}",
        "final_url": cap_meta.get("final_url") or None,
        "completed_reason": cap_meta.get("completed_reason") or "captured",
        "cookie_count": len(cookies),
        "cookie_names": sorted({str(c.get("name") or "") for c in cookies if c.get("name")}),
        "captured_header_names": sorted(auth_headers.keys()),
        "captured_header_count": len(auth_headers),
        "local_storage_keys": sorted(set(ls_keys)),
        "user_agent": state.get("lasr_user_agent") or None,
        "turnstile_reloads": cap_meta.get("turnstile_reloads") or 0,
        "blocked_url_patterns": list(cap_meta.get("blocked_url_patterns") or []),
        "saved_path": saved_file or None,
        "imported_to_run": str(run_id).strip() if imported_summary else None,
        "session_profile": (
            imported_summary.get("session_profile") if imported_summary else None
        ),
    }
