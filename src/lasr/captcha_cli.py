"""CLI lane for the Self-Complete Captcha modules (``lasr captcha ...``).

Every subcommand runs in-process against the same runtime the hunt uses:
scope-checked requests, evidence digests, and masked tokens. Nothing here
prints a raw token unless the operator passes ``--reveal``.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .captcha import CaptchaVault, detect_from_html, mask_token
from .captcha_probe import probe_endpoint
from .network_guard import NetworkGuard

_FAST_GUIDELINES_FALLBACK = None


def _fast_guidelines() -> Any:
    """Reuse the benchmark's fast pacing so a probe is not rate-limited away."""
    global _FAST_GUIDELINES_FALLBACK
    if _FAST_GUIDELINES_FALLBACK is None:
        from .pacing import HostPacer, ProgramGuidelines  # noqa: F401
        from .waf_benchmark import _FAST_GUIDELINES  # type: ignore[attr-defined]
        _FAST_GUIDELINES_FALLBACK = _FAST_GUIDELINES
    return _FAST_GUIDELINES_FALLBACK


def _env(url: str) -> tuple[Any, Any, Path, tempfile.TemporaryDirectory]:
    """Build a throwaway store/workspace with private-network access only for
    loopback targets, mirroring ``probe_live_waf``."""
    from .store import EventStore

    host = (urlsplit(url).hostname or "").lower()
    allow_private = host in {"127.0.0.1", "localhost", "::1"}
    guard = NetworkGuard(allow_private=allow_private)
    tmp = tempfile.TemporaryDirectory(prefix="lasr-captcha-")
    root = Path(tmp.name)
    store = EventStore(root / "captcha.db")
    workspace = root / "ws"
    workspace.mkdir(parents=True, exist_ok=True)
    return guard, store, workspace, tmp


def _print(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True, default=str))


def _detect(args: Any) -> dict[str, Any]:
    from .tools import HuntScope, ToolExecutor

    guard, store, workspace, tmp = _env(args.url)
    try:
        scope = HuntScope.build(args.url)
        tools = ToolExecutor(
            store=store, run_id="captcha-detect", workspace=workspace,
            scope=scope, network_guard=guard,
            pacing_guidelines=_fast_guidelines())
        result = tools.execute("http_request", {
            "method": "GET", "url": args.url, "timeout": args.timeout},
            {"role": "worker"})
        body = str(result.get("body") or "")
        detection = detect_from_html(body, url=str(result.get("url") or args.url))
        return {
            "status": result.get("status"),
            "evidence_sha256": result.get("evidence_sha256"),
            "detection": detection,
            "browser_hint": ("use `lasr captcha mint --url ...` when the widget "
                             "is rendered by JavaScript and the markup is empty"),
        }
    finally:
        store.close()
        tmp.cleanup()


def _mint(args: Any) -> dict[str, Any]:
    from .browser import BrowserTool, CamoufoxBackend
    from .tools import HuntScope

    from .store import EventStore

    host = (urlsplit(args.url).hostname or "").lower()
    allow_private = host in {"127.0.0.1", "localhost", "::1"}
    guard = NetworkGuard(allow_private=allow_private)
    tmp = tempfile.TemporaryDirectory(prefix="lasr-captcha-mint-")
    root = Path(tmp.name)
    store = EventStore(root / "captcha.db")
    workspace = root / "ws"
    workspace.mkdir(parents=True, exist_ok=True)
    vault = CaptchaVault()
    browser = None
    try:
        scope = HuntScope.build(args.url)
        backend = CamoufoxBackend(headless=True, humanize=False,
                                  network_guard=guard)
        browser = BrowserTool(store=store, run_id="captcha-mint",
                              workspace=workspace, scope=scope,
                              backend=backend, network_guard=guard,
                              captcha_vault=vault)
        ctx = {"role": "worker"}
        goto = browser.execute({"action": "goto", "url": args.url}, ctx)
        if goto.get("error"):
            return {"error": goto.get("error"), "goto": goto}
        if args.wait_seconds > 0:
            import time
            time.sleep(min(30.0, float(args.wait_seconds)))
        mint = browser.execute({
            "action": "captcha", "op": "mint", "url": args.url,
            "sitekey": args.sitekey or "", "action_name": args.action_name or "",
            "version": args.version or ""}, ctx)
        if mint.get("minted"):
            mint["vault_hosts"] = vault.names()
            mint["evidence_sha256"] = goto.get("evidence_sha256")
        return mint
    finally:
        if browser is not None:
            browser.close()
        store.close()
        tmp.cleanup()


def _probe(args: Any) -> dict[str, Any]:
    from .tools import HuntScope, ToolExecutor

    guard, store, workspace, tmp = _env(args.url)
    vault = CaptchaVault()
    mint_result: dict[str, Any] = {"attempted": False}
    browser = None
    try:
        scope = HuntScope.build(args.url)
        if not args.no_mint:
            from .browser import BrowserTool, CamoufoxBackend
            try:
                backend = CamoufoxBackend(headless=True, humanize=False,
                                          network_guard=guard)
                browser = BrowserTool(
                    store=store, run_id="captcha-probe", workspace=workspace,
                    scope=scope, backend=backend, network_guard=guard,
                    captcha_vault=vault)
                browser.execute({"action": "goto", "url": args.url},
                                {"role": "worker"})
                mint_result = browser.execute({
                    "action": "captcha", "op": "mint", "url": args.url},
                    {"role": "worker"})
                mint_result["attempted"] = True
            except Exception as exc:  # Camoufox missing: vault stays empty
                mint_result = {"attempted": True, "minted": False,
                               "error": f"{type(exc).__name__}: {exc}"}
        tools = ToolExecutor(
            store=store, run_id="captcha-probe", workspace=workspace,
            scope=scope, network_guard=guard, browser=browser,
            pacing_guidelines=_fast_guidelines())

        def http(**kwargs: Any) -> dict[str, Any]:
            return tools.execute("http_request", kwargs, {"role": "worker"})

        template = args.body_template
        if template:
            candidate = Path(template)
            if candidate.is_file():
                template = candidate.read_text(encoding="utf-8")
        result = probe_endpoint(
            args.url, method=args.method, body_template=template,
            field=args.field, vault=vault, http=http,
            identity=args.identity or "",
            success_markers=args.success_marker,
            mismatch_token=args.mismatch_token or "",
            expired_token=args.expired_token or "")
        result["mint"] = {k: v for k, v in mint_result.items()
                          if k not in {"revealed"}}
        return result
    finally:
        if browser is not None:
            browser.close()
        store.close()
        tmp.cleanup()


def _solve_audio(args: Any) -> dict[str, Any]:
    import hashlib

    from .captcha_audio import load_stt, solve_recaptcha_audio

    engine: Any = None

    def stt(wav: bytes) -> str:
        # Lazy: the model only loads once a challenge actually yields audio.
        nonlocal engine
        if engine is None:
            engine = load_stt(args.model or "")
        return engine(wav)

    result = solve_recaptcha_audio(
        args.sitekey, version=args.version,
        max_attempts=max(1, int(args.attempts)), stt=stt)
    token = str(result.get("token") or "")
    if token:
        result["token_sha256"] = hashlib.sha256(
            token.encode("utf-8")).hexdigest()
        result["token_length"] = len(token)
        if args.reveal:
            result["token"] = token
        else:
            result.pop("token", None)
            result["masked"] = mask_token(token)
    return result


def run_captcha_command(args: Any) -> None:
    command = str(getattr(args, "captcha_command", "") or "")
    if command == "detect":
        _print(_detect(args))
    elif command == "mint":
        _print(_mint(args))
    elif command == "probe":
        _print(_probe(args))
    elif command == "solve-audio":
        _print(_solve_audio(args))
    elif command == "grid":
        from .captcha_grid import GridCaptchaError, run_grid_command
        try:
            _print(run_grid_command(args))
        except GridCaptchaError as exc:
            _print({"lane": "grid", "error": "grid_captcha",
                    "message": str(exc)})
            raise SystemExit(2) from exc
    else:  # argparse requires a subcommand; keep a clean failure anyway
        print(f"lasr captcha: unknown command {command!r}", file=sys.stderr)
        raise SystemExit(2)
