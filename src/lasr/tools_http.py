"""HTTP, browser, playbook, recon, and OOB tools."""
from __future__ import annotations
import os

import hashlib
import json
import re
import time
import urllib.request
from contextlib import nullcontext
from typing import Any
from urllib.parse import urlsplit

from . import tls_fingerprint
from .canary import detect_canary, has_blocking_signal, public_canary_signals
from .identities import identity_fingerprint, normalize_identity_name
from .network_guard import (GuardedHTTPHandler, GuardedHTTPSHandler,
                            NetworkBlockedError)
from .pacing import parse_retry_after, request_fingerprint
from .proxy import ForcedProxyHandler, redact_headers as _redact_response_headers
from .proxy_pool import redact_proxy_url
from .socks_proxy import (Socks5HTTPHandler, Socks5HTTPSHandler,
                           is_socks_proxy_url)
from .surface import (SurfaceGraph, extract_hosts, extract_js_assets,
                      parse_response, recon_probe_targets)
from .tools_base import (MAX_BURST_REQUESTS, MAX_HTTP_BYTES,
                         ToolExecutorState)
from .tls_fingerprint import is_sensitive_redirect_header
from .url_policy import AmbiguousURLError, parse_strict_url


_HEADER_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class HttpToolsMixin(ToolExecutorState):
    def _inject_captcha_token(
            self, field: str, body: Any, host: str,
            ctx: dict[str, Any]) -> tuple[str, str] | dict[str, Any]:
        """Inject the vaulted reCAPTCHA token for ``host`` into the body.

        Explicit opt-in: without ``captcha_field`` no token is ever sent.
        Returns ``(body, mode)`` on success or an error dict.
        """
        from .captcha import CaptchaError, inject_token

        vault = getattr(self.browser, "captcha_vault", None)
        if vault is None:
            return {"error": "captcha_token_missing", "host": host,
                    "message": ("no captcha vault on the browser; mint a token "
                                "first with browser(action='captcha', op='mint')")}
        token = vault.get(host)
        if not token:
            meta = vault.metadata(host)
            return {"error": "captcha_token_missing", "host": host,
                    "expired": meta is not None,
                    "message": ("mint a fresh token with "
                                "browser(action='captcha', op='mint')")}
        try:
            new_body, mode = inject_token(
                body.decode("utf-8", "replace")
                if isinstance(body, (bytes, bytearray)) else str(body or ""),
                field, token)
        except CaptchaError as exc:
            return {"error": "captcha_injection_failed", "host": host,
                    "field": field, "message": str(exc)}
        return new_body, mode

    def _browser(self, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
        if self.browser is None:
            return {"error": "browser_unavailable",
                    "message": "browser tool is only wired in team mode"}
        return self.browser.execute(args, context)

    def _blocked_network(self, host: str | None, port: int | None,
                         context: dict[str, Any] | None, *, tool: str,
                         url: str) -> dict[str, Any] | None:
        guard = self.network_guard
        if guard is None:
            return None
        ok, reason = guard.check(host, port, scope=self.scope)
        if ok:
            return None
        ctx = context or {}
        result: dict[str, Any] = {
            "error": reason, "reason": reason, "host": host or "", "url": url,
            "message": f"network guard blocked destination: {reason}"}
        self.store.append("hunt.network_blocked", {
            "run_id": self.run_id, "tool": tool, **result,
            "role": ctx.get("role"), "intent_id": ctx.get("intent_id"),
            **({"via": ctx["via"], "script_id": ctx.get("script_id")}
               if ctx.get("via") else {})})
        return result

    def _http_request(self, args: dict[str, Any], context: dict[str, Any] | None = None) -> dict[str, Any]:
        from .kill_switch import KillSwitchActive, assert_not_killed
        try:
            assert_not_killed("http_request")
        except KillSwitchActive as exc:
            return {"error": "kill_switch_active", "message": str(exc)}
        method = str(args.get("method") or "GET").upper()
        url = str(args.get("url") or "")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return {"error": "invalid_url", "url": url,
                    "message": "only absolute http(s) URLs are accepted"}
        ctx = context or {}
        if not (self.scope.allows(parsed.hostname)
                or self.gate.host_registry.is_approved(parsed.hostname or "")):
            denial = {"error": "out_of_scope", "denied": True, "url": url,
                      "host": parsed.hostname, "allowed_hosts": list(self.scope.allowed_hosts),
                      "message": "host is outside the hunt scope allowlist"}
            self.store.append("hunt.scope_denied", {
                "run_id": self.run_id, **denial,
                "role": ctx.get("role"), "intent_id": ctx.get("intent_id"),
                **({"via": ctx["via"], "script_id": ctx.get("script_id")}
                   if ctx.get("via") else {})})
            return denial
        host = (parsed.hostname or "").lower().rstrip(".")
        if (method not in {"GET", "HEAD", "OPTIONS"}
                and host in self._honeypot_read_only_hosts):
            self.store.append("honeypot.read_only_denied", {
                "run_id": self.run_id, "host": host, "url": url,
                "method": method, "role": ctx.get("role"),
                "intent_id": ctx.get("intent_id"),
                "reason": ("host observed as a weak honeypot lure; "
                           "only read-only requests are allowed")})
            return {
                "error": "honeypot_read_only", "host": host, "url": url,
                "method": method,
                "message": ("host was flagged by a structured honeypot "
                            "signal; only read-only requests are allowed")}
        try:
            guard_port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            guard_port = None
        blocked = self._blocked_network(host, guard_port, ctx,
                                        tool="http_request", url=url)
        if blocked is not None:
            return blocked
        pacer = self.pacer or getattr(self.gate, "pacer", None)
        if pacer is not None:
            paused = pacer.paused(host)
            if paused is not None:
                return {
                    "error": "host_paused", "host": host, "url": url,
                    "retry_after_seconds": paused["retry_after_seconds"],
                    "paused_until": paused["paused_until"],
                    "consecutive_blocks": paused["consecutive_blocks"],
                    "message": (f"host {host} is paused after repeated blocks; "
                                f"retry in {paused['retry_after_seconds']}s")}
        operator_headers: dict[str, str] = {}
        broker = getattr(self, "credential_broker", None)
        if broker is not None:
            operator_headers.update(broker.headers_for_http())
        for key, value in (getattr(self, "extra_headers", None) or {}).items():
            if str(key).strip() and str(value).strip():
                operator_headers[str(key).strip()] = str(value).strip()
        operator_headers[self.identify[0]] = self.identify[1]
        operator_lower = {k.lower() for k in operator_headers}

        headers: dict[str, str] = {}
        raw_headers = args.get("headers") or {}
        if isinstance(raw_headers, dict):
            for key, value in raw_headers.items():
                name = str(key)
                if not _HEADER_TOKEN_RE.fullmatch(name):
                    return {"error": "invalid_header_name", "header": name[:100],
                            "message": "header names must be RFC 7230 tokens"}
                if name.lower() in operator_lower:
                    continue  # operator headers cannot be overridden by model
                headers[name] = str(value)
        for key, value in operator_headers.items():
            headers[key] = value
        raw_identity = str(args.get("identity") or "").strip()
        identity_name = normalize_identity_name(raw_identity, self.identities)
        identity = None
        if identity_name:
            if self.identities is None or not self.identities.has(identity_name):
                return {"error": "unknown_identity", "identity": identity_name,
                        "message": "identity is not configured by the operator"}
            identity = self.identities.get(identity_name)
            for key, value in identity.headers.items():
                if str(key).lower() in operator_lower:
                    continue
                headers[str(key)] = str(value)
            for key, value in operator_headers.items():
                headers[key] = value
        tls_profile: str | None = None
        if args.get("tls_impersonate") is not None:
            try:
                tls_profile = tls_fingerprint.normalize_impersonate(
                    args.get("tls_impersonate"))
            except ValueError as exc:
                return {"error": "unsupported_tls_impersonate", "url": url,
                        "message": str(exc)}
        elif identity is not None and identity.tls_profile:
            try:
                tls_profile = tls_fingerprint.normalize_impersonate(
                    identity.tls_profile)
            except ValueError as exc:
                return {"error": "unsupported_tls_impersonate", "url": url,
                        "message": str(exc)}
        chunked = bool(args.get("chunked"))
        if chunked and not tls_profile:
            try:
                tls_profile = tls_fingerprint.normalize_impersonate(
                    (identity.tls_profile if identity is not None else None)
                    or os.environ.get("LASR_HARNESS_TLS_IMPERSONATE")
                    or "firefox")
            except ValueError as exc:
                return {"error": "unsupported_tls_impersonate", "url": url,
                        "message": str(exc)}
        if tls_profile and not tls_fingerprint.is_available():
            return {"error": "tls_impersonation_unavailable", "url": url,
                    "profile": tls_profile,
                    "message": ("curl_cffi is not installed; install the "
                                "fingerprint extra (pip install "
                                "'lasr-prototype[fingerprint]')")}
        fingerprint = None
        if identity is not None:
            fingerprint = identity_fingerprint(identity, tls_profile or "")
        elif tls_profile:
            fingerprint = identity_fingerprint(None, tls_profile)
        if fingerprint and fingerprint.get("applied"):
            if (fingerprint.get("user_agent")
                    and not any(str(key).lower() == "user-agent"
                                for key in headers)):
                headers["User-Agent"] = fingerprint["user_agent"]
            if (fingerprint.get("accept_language")
                    and not any(str(key).lower() == "accept-language"
                                for key in headers)):
                headers["Accept-Language"] = fingerprint["accept_language"]
        proxy_endpoint = None
        effective_proxy_url = self.proxy_url
        if self.proxy_pool is not None:
            prefer_region = identity.proxy_region if identity is not None else ""
            proxy_endpoint = self.proxy_pool.select(
                identity=identity_name, host=host, region=prefer_region)
            if proxy_endpoint is not None:
                effective_proxy_url = proxy_endpoint.url
        if self.waf is not None:
            clearance_header = self.waf.cookie_header_for(host)
            existing_cookie = next(
                (str(k) for k in headers if str(k).lower() == "cookie"), "")
            if clearance_header and not existing_cookie:
                cookie_value = clearance_header
                if identity is not None:
                    self.identities.seed_cookies(identity_name, url)
                    jar = self.identities.jar_for(identity_name)
                    probe = urllib.request.Request(url)
                    jar.add_cookie_header(probe)
                    jar_cookie = probe.get_header("Cookie") or ""
                    if jar_cookie and clearance_header not in jar_cookie:
                        cookie_value = clearance_header + "; " + jar_cookie
                headers["Cookie"] = cookie_value
        if not any(str(key).lower() == "user-agent" for key in headers) \
                and not tls_profile:
            headers["User-Agent"] = (
                "LASR-hunt/0.6 (autonomous security research)")
        body = args.get("body")
        captcha_field = str(args.get("captcha_field") or "").strip()
        if captcha_field:
            injected = self._inject_captcha_token(captcha_field, body, host, ctx)
            if isinstance(injected, dict):
                return injected
            body, mode = injected
            self.store.append("http.captcha_injected", {
                "run_id": self.run_id, "host": host, "field": captcha_field,
                "mode": mode, "url": url,
                "role": ctx.get("role"), "intent_id": ctx.get("intent_id")})
        data = body.encode() if isinstance(body, str) and body else None
        timeout = max(1.0, min(float(args.get("timeout") or 30), 120.0))
        max_bytes = max(1024, min(int(args.get("max_bytes") or 65536), MAX_HTTP_BYTES))
        follow = bool(args.get("follow_redirects", True))
        scope, run_id, store = self.scope, self.run_id, self.store
        registry = self.gate.host_registry
        tools_self = self

        def _network_allowed(candidate_host: str | None, port: int | None,
                             redirect_url: str) -> bool:
            guard = tools_self.network_guard
            if guard is None:
                return True
            allowed, block_reason = guard.check(candidate_host, port,
                                                scope=scope)
            if allowed:
                return True
            store.append("hunt.network_blocked", {
                "run_id": run_id, "tool": "http_request_redirect",
                "error": block_reason, "reason": block_reason,
                "host": candidate_host or "",
                "url": redirect_url,
                "message": (f"network guard blocked destination: "
                            f"{block_reason}")})
            return False

        dedupe_key = None
        if (pacer is not None and not ctx.get("_no_dedupe") and not tls_profile
                and method in {"GET", "HEAD"}
                and pacer.guidelines.dedupe_window_seconds > 0):
            dedupe_key = request_fingerprint(method, url, body, identity_name,
                                             headers)
            cached = pacer.dedupe_lookup(host, dedupe_key)
            if cached is not None:
                self.store.append("http.deduped", {
                    "run_id": run_id, "host": host, "url": url,
                    "method": method,
                    "evidence_sha256": cached.get("evidence_sha256", ""),
                    "role": ctx.get("role"), "intent_id": ctx.get("intent_id")})
                return {**cached, "_deduped": True,
                        "deduped_from_evidence_sha256": cached.get(
                            "evidence_sha256", "")}

        def _redirect_allowed(newurl: str, redirect_method: str) -> bool:
            try:
                strict = parse_strict_url(newurl)
            except AmbiguousURLError as exc:
                store.append("hunt.scope_denied", {
                    "run_id": run_id, "error": "ambiguous_redirect_url",
                    "denied": True, "url": newurl, "reason": str(exc)})
                return False
            cand_host = strict.host
            if not (scope.allows(cand_host) or registry.is_approved(cand_host)):
                store.append("hunt.scope_denied", {
                    "run_id": run_id, "error": "out_of_scope_redirect",
                    "denied": True, "url": newurl, "host": cand_host,
                    "allowed_hosts": list(scope.allowed_hosts)})
                return False
            never_list = getattr(tools_self, "never_list", None) or getattr(
                tools_self.gate, "never_list", None)
            if never_list is not None:
                viol = never_list.check_host(cand_host)
                if viol is not None:
                    store.append("hunt.scope_denied", {
                        "run_id": run_id, "error": "never_list_redirect",
                        "denied": True, "url": newurl, "host": cand_host,
                        "reason": viol.message})
                    return False
            roe = getattr(tools_self, "roe", None) or getattr(
                tools_self.gate, "roe", None)
            if roe is not None:
                roe_dec = roe.evaluate("http_request", {
                    "method": redirect_method, "url": newurl})
                if not roe_dec.allowed:
                    store.append("hunt.scope_denied", {
                        "run_id": run_id, "error": "roe_redirect_denied",
                        "denied": True, "url": newurl, "host": cand_host,
                        "reason": roe_dec.reason})
                    return False
            policy_gate = getattr(tools_self, "policy", None) or getattr(
                tools_self.gate, "policy", None)
            if policy_gate is not None:
                pol_args: dict[str, Any] = {
                    "method": redirect_method, "url": newurl}
                if identity_name:
                    pol_args["identity"] = identity_name
                pol_ok, pol_reason, _pol_reasons = policy_gate.check(
                    "http_request", pol_args)
                if not pol_ok:
                    store.append("hunt.scope_denied", {
                        "run_id": run_id, "error": "policy_redirect_denied",
                        "denied": True, "url": newurl, "host": cand_host,
                        "reason": pol_reason})
                    return False
            redirect_port = strict.port or (
                443 if strict.scheme == "https" else 80)
            return _network_allowed(cand_host, redirect_port, newurl)

        class _RedirectHandler(urllib.request.HTTPRedirectHandler):
            max_redirections = 5

            def redirect_request(self, req, fp, code, msg, hdrs, newurl):  # noqa: ANN001
                if not follow:
                    return None
                req_method = req.get_method().upper()
                if code == 303 or (code in {301, 302} and req_method == "POST"):
                    redirect_method = "HEAD" if req_method == "HEAD" else "GET"
                else:
                    redirect_method = req_method
                if not _redirect_allowed(newurl, redirect_method):
                    return None
                new_request = super().redirect_request(
                    req, fp, code, msg, hdrs, newurl)
                if new_request is None:
                    return None
                old_parts = urlsplit(req.full_url)
                new_parts = urlsplit(newurl)
                old_port = old_parts.port or (
                    443 if old_parts.scheme == "https" else 80)
                new_port = new_parts.port or (
                    443 if new_parts.scheme == "https" else 80)
                origin_changed = (
                    (old_parts.hostname or "").lower()
                    != (new_parts.hostname or "").lower()
                    or old_port != new_port
                    or old_parts.scheme.lower() != new_parts.scheme.lower()
                )
                if origin_changed:
                    for store_name in ("headers", "unredirected_hdrs"):
                        store = getattr(new_request, store_name, None)
                        if isinstance(store, dict):
                            for key in list(store):
                                if is_sensitive_redirect_header(key):
                                    del store[key]
                return new_request

        handlers: list[Any] = []
        if effective_proxy_url:
            if is_socks_proxy_url(effective_proxy_url):
                handlers.append(urllib.request.ProxyHandler({}))
                handlers.append(Socks5HTTPHandler(effective_proxy_url))
                handlers.append(Socks5HTTPSHandler(effective_proxy_url))
            else:
                handlers.append(ForcedProxyHandler(effective_proxy_url))
        elif self.network_guard is not None:
            handlers.append(urllib.request.ProxyHandler({}))
            handlers.append(GuardedHTTPHandler(self.network_guard, scope))
            handlers.append(GuardedHTTPSHandler(self.network_guard, scope))
        handlers.append(_RedirectHandler())
        if identity is not None and not tls_profile:
            self.identities.seed_cookies(identity_name, url)
            handlers.append(urllib.request.HTTPCookieProcessor(
                self.identities.jar_for(identity_name)))
        opener = None if tls_profile else urllib.request.build_opener(*handlers)
        started = time.monotonic()
        max_retries = (max(0, int(pacer.guidelines.max_retries))
                       if pacer is not None else 0)
        retries = 0
        retry_history: list[dict[str, Any]] = []
        sent_truncated = False
        while True:
            sent_truncated = False
            slot = pacer.slot(host) if pacer is not None else nullcontext()
            with slot:
                if tls_profile:
                    if identity is not None:
                        self.identities.seed_cookies(identity_name, url)
                    try:
                        sent = tls_fingerprint.send_curl_cffi(
                            method=method, url=url, headers=headers, body=data,
                            timeout=timeout, max_bytes=max_bytes,
                            follow_redirects=follow, profile=tls_profile,
                            proxy_url=effective_proxy_url,
                            cookie_jar=(self.identities.jar_for(identity_name)
                                        if identity is not None else None),
                            host_allowed=lambda h: bool(
                                (scope.allows(h)
                                 or registry.is_approved(h or ""))
                                and _network_allowed(h, None, h or "")),
                            url_allowed=_redirect_allowed,
                            network_guard=self.network_guard,
                            scope=scope, chunked=chunked)
                    except tls_fingerprint.NetworkBlockedTransportError as exc:
                        blocked_result = {
                            "error": exc.reason, "reason": exc.reason,
                            "host": exc.host or host,
                            "url": exc.url or url,
                            "message": str(exc)}
                        self.store.append("hunt.network_blocked", {
                            "run_id": self.run_id, "tool": "http_request",
                            **blocked_result, "role": ctx.get("role"),
                            "intent_id": ctx.get("intent_id")})
                        return blocked_result
                    except tls_fingerprint.TransportError as exc:
                        if self.proxy_pool is not None and proxy_endpoint is not None:
                            self.proxy_pool.report_failure(
                                proxy_endpoint, reason="transport_error")
                        return {"error": "request_failed", "url": url,
                                "message": str(exc) or "curl_cffi transport failed"}
                    status = int(sent["status"])
                    resp_headers = dict(sent["headers"])
                    final_url = str(sent["final_url"])
                    raw = bytes(sent["body"])
                    sent_truncated = bool(sent.get("truncated"))
                    blocked_redirect = sent.get("blocked_redirect")
                    if blocked_redirect:
                        store.append("hunt.scope_denied", {
                            "run_id": run_id,
                            "error": "out_of_scope_redirect", "denied": True,
                            "url": blocked_redirect.get("url", ""),
                            "host": blocked_redirect.get("host", ""),
                            "allowed_hosts": list(scope.allowed_hosts)})
                else:
                    request = urllib.request.Request(
                        url, data=data, headers=headers, method=method)
                    try:
                        assert opener is not None
                        with opener.open(request, timeout=timeout) as response:
                            status, resp_headers, final_url = response.status, dict(response.headers.items()), response.geturl()
                            raw = response.read(max_bytes + 1)
                    except urllib.error.HTTPError as exc:
                        status = exc.code
                        resp_headers = dict(exc.headers.items()) if exc.headers else {}
                        final_url = exc.geturl() or url
                        raw = exc.read(max_bytes + 1) if exc.fp else b""
                    except (urllib.error.URLError, TimeoutError, OSError) as exc:
                        blocked_error = getattr(exc, "reason", None)
                        if isinstance(blocked_error, NetworkBlockedError):
                            reason = blocked_error.reason
                            blocked_result = {
                                "error": reason, "reason": reason,
                                "host": host, "url": url,
                                "message": (f"network guard blocked destination: "
                                            f"{reason}")}
                            self.store.append("hunt.network_blocked", {
                                "run_id": self.run_id, "tool": "http_request",
                                **blocked_result, "role": ctx.get("role"),
                                "intent_id": ctx.get("intent_id")})
                            return blocked_result
                        if self.proxy_pool is not None and proxy_endpoint is not None:
                            self.proxy_pool.report_failure(
                                proxy_endpoint, reason="transport_error")
                        return {"error": "request_failed", "url": url, "message": str(exc)}
            truncated = sent_truncated or len(raw) > max_bytes
            raw = raw[:max_bytes]
            digest = self._put_evidence(
                raw, resp_headers.get("Content-Type", "application/octet-stream"),
                "http_request", ctx)
            canary_config = getattr(getattr(self.gate, "policy", None), "canary", None)
            canary_signals = detect_canary(
                status=status, headers=resp_headers,
                body=raw.decode("utf-8", "replace"), url=final_url,
                config=canary_config)
            will_retry = (status in (429, 503) and retries < max_retries
                          and pacer is not None)
            policy_args: dict[str, Any] = {"method": method, "url": url}
            if identity_name:
                policy_args["identity"] = identity_name
            if will_retry and self.policy is not None:
                try:
                    allowed, _reason, _reasons = self.policy.check(
                        "http_request", policy_args)
                except Exception:
                    allowed = True
                if not allowed:
                    will_retry = False
            pacing_info = (pacer.observe(host, status, resp_headers,
                                         canary_signals,
                                         retry=retries > 0,
                                         defer_retry_after=will_retry)
                           if pacer is not None else {})
            if will_retry and not pacing_info.get("paused_by_block"):
                assert pacer is not None
                lower_headers = {str(k).lower(): str(v)
                                 for k, v in resp_headers.items()}
                retry_after = parse_retry_after(lower_headers.get("retry-after"))
                delay = pacer.retry_delay(host, retries + 1, retry_after)
                pacer.record_retry(host, retries + 1, status, delay, retry_after)
                retry_history.append({
                    "attempt": retries + 1, "status": status,
                    "delay_seconds": round(float(delay), 3),
                    "retry_after_seconds": retry_after,
                    "evidence_sha256": digest})
                retries += 1
                if self.policy is not None:
                    try:
                        self.policy.record("http_request", policy_args)
                    except Exception:
                        pass
                pacer.sleep(delay)
                continue
            break
        if opener is not None:
            try:
                opener.close()
                opener_handlers = getattr(opener, "handlers", None)
                if isinstance(opener_handlers, list):
                    for handler in list(opener_handlers):
                        setattr(handler, "parent", None)
                    opener_handlers.clear()
            except Exception:
                pass
        waf_decision = None
        if self.waf is not None:
            waf_decision = self.waf.observe(
                host, status, resp_headers, canary_signals, url=final_url)
        if self.proxy_pool is not None and proxy_endpoint is not None:
            proxy_failed = bool(
                has_blocking_signal(canary_signals)
                or status in {403, 407, 429, 502, 503, 504}
                or (waf_decision is not None
                    and waf_decision.get("blocked")))
            if proxy_failed:
                self.proxy_pool.report_failure(
                    proxy_endpoint, reason=f"http_{status}")
            elif 200 <= status < 400:
                self.proxy_pool.report_success(proxy_endpoint)
        proxy_rotated_to: str | None = None
        if (waf_decision is not None
                and waf_decision.get("should_rotate_proxy")
                and self.proxy_pool is not None):
            prefer_region = identity.proxy_region if identity is not None else ""
            rotated = self.proxy_pool.rotate(
                identity=identity_name, host=host, region=prefer_region)
            proxy_rotated_to = rotated.url if rotated is not None else None
            self.store.append("proxy.rotated", {
                "run_id": self.run_id, "host": host,
                "identity": identity_name or None,
                "from": (redact_proxy_url(proxy_endpoint.url)
                         if proxy_endpoint is not None else ""),
                "to": redact_proxy_url(proxy_rotated_to or ""),
                "region": rotated.region if rotated is not None else "",
                "reason": "waf_ladder", "action": "rotate_proxy"})
        if canary_signals:
            self.store.append("canary.detected", {
                "run_id": self.run_id, "source": "http_request",
                "url": final_url, "status": status,
                "identity": identity_name or None,
                "evidence_sha256": digest,
                "signals": public_canary_signals(canary_signals)})
        discovered = []
        for candidate in (final_url, *(v for k, v in resp_headers.items()
                                        if k.lower() == "location")):
            host_candidate = urlsplit(candidate).hostname if candidate else None
            if host_candidate and not self.scope.allows(host_candidate):
                discovered.append(host_candidate)
        if discovered:
            registry.record_discovered(discovered, source="http_response")
        # Raw exchange capture: verbatim request/response headers and cookie
        # values are kept in a local evidence blob for replay/inspection.
        # The model-visible result below stays redacted; report
        # finalization redacts the raw capture before anything is shared.
        exchange_raw_cookies: dict[str, str] = {}
        for source_headers in (headers, resp_headers):
            for key, value in source_headers.items():
                lowered = str(key).lower()
                if lowered in {"cookie", "set-cookie"}:
                    exchange_raw_cookies[lowered] = str(value)
        secret_broker_headers = (
            {name.lower() for name in broker.secret_header_names()}
            if broker is not None else set()
        )
        exchange_req_headers = {
            str(k): ("[REDACTED]" if str(k).lower() in secret_broker_headers
                     else (broker.mask_text(str(v)) if broker is not None else str(v)))
            for k, v in headers.items()
        }
        exchange_resp_headers = {
            str(k): (broker.mask_text(str(v)) if broker is not None else str(v))
            for k, v in resp_headers.items()
        }
        exchange = {
            "method": method, "url": url, "final_url": final_url,
            "status": status, "identity": identity_name or None,
            "tls_impersonate": tls_profile,
            "request_headers": exchange_req_headers,
            "response_headers": exchange_resp_headers,
            "raw_cookies": exchange_raw_cookies,
            "request_body_sha256": (
                hashlib.sha256(data).hexdigest() if data else ""),
            "response_body_sha256": digest,
        }
        exchange_digest = self._put_evidence(
            json.dumps(exchange, sort_keys=True).encode("utf-8"),
            "application/json", "http.exchange", ctx)
        if identity is not None:
            try:
                self.identities.save()
            except OSError:
                pass
            result_headers = self.identities.redact_headers(resp_headers)
            self.store.append("identity.request", {
                "run_id": self.run_id, "identity": identity_name,
                "url": final_url, "status": status,
                "evidence_sha256": digest,
                "exchange_evidence_sha256": exchange_digest,
                "cookie_count": len(list(
                    self.identities.jar_for(identity_name)))})
        else:
            result_headers = _redact_response_headers(resp_headers)
        result = {"status": status, "url": final_url, "headers": result_headers,
                  "body": raw.decode("utf-8", "replace"), "truncated": truncated,
                  "byte_length": len(raw), "evidence_sha256": digest,
                  "exchange_evidence_sha256": exchange_digest,
                  "elapsed_seconds": round(time.monotonic() - started, 3),
                  "retries": retries, "pacing": pacing_info}
        if tls_profile:
            result["tls_impersonation"] = {
                "profile": tls_profile, "applied": True,
                "backend": "curl_cffi"}
        if retry_history:
            result["retry_history"] = retry_history
        if identity is not None:
            result["identity"] = identity_name
        if fingerprint and fingerprint.get("applied"):
            result["_identity_fingerprint"] = fingerprint
        if self.proxy_pool is not None:
            proxy_meta = {
                "url": (redact_proxy_url(proxy_endpoint.url)
                        if proxy_endpoint is not None else ""),
                "region": (proxy_endpoint.region
                           if proxy_endpoint is not None else ""),
                "label": (proxy_endpoint.label
                          if proxy_endpoint is not None else ""),
                "selected": proxy_endpoint is not None,
            }
            if proxy_rotated_to:
                proxy_meta["rotated_to"] = redact_proxy_url(proxy_rotated_to)
            result["_proxy"] = proxy_meta
        elif effective_proxy_url:
            result["_proxy"] = {
                "url": redact_proxy_url(effective_proxy_url),
                "region": "", "label": "",
                "selected": True}
        if canary_signals:
            result["_canary"] = public_canary_signals(canary_signals)
        if waf_decision is not None and (
                waf_decision.get("blocked")
                or waf_decision.get("state") not in {"clear", "detected"}
                or waf_decision.get("action") not in {"none", ""}
                or waf_decision.get("clearance_cached")):
            result["_waf"] = waf_decision
        if not args.get("_skip_surface_ingest"):
            try:
                inventory = parse_response(
                    final_url or url, status, resp_headers,
                    raw.decode("utf-8", "replace"))
            except Exception:
                inventory = None
            if inventory is not None and (
                    inventory.get("recognized")
                    or inventory.get("endpoints")):
                self.store.append("surface.inventory", {
                    "run_id": self.run_id, "url": final_url or url,
                    "status": status, "document": inventory["document"],
                    "source": inventory["source"],
                    "evidence_sha256": digest,
                    "hosts": inventory["hosts"],
                    "endpoints": inventory["endpoints"],
                    "counts": inventory["counts"]})
                result["_surface"] = {
                    "document": inventory["document"],
                    "source": inventory["source"],
                    "hosts": inventory["counts"]["hosts"],
                    "endpoints": inventory["counts"]["endpoints"]}
        if (waf_decision is not None and waf_decision.get("should_handoff")
                and self.browser is not None
                and not args.get("_waf_replayed")
                and args.get("waf_handoff", True)):
            handoff_args = {
                "action": "solve", "url": final_url or url,
                "identity": identity_name,
                "vendor": waf_decision.get("vendor") or "",
            }
            handoff_ctx = {**ctx}
            handoff_ctx.pop("_reserve_inner_tool", None)
            solve = self.execute("browser", handoff_args, handoff_ctx)
            handoff: dict[str, Any] = {
                "attempted": True,
                "cleared": bool(solve.get("cleared")),
                "vendor": solve.get("vendor", ""),
                "clearance_cookie_names": solve.get(
                    "clearance_cookie_names", []),
                "error": solve.get("error"),
            }
            if solve.get("evidence_sha256"):
                handoff["evidence_sha256"] = solve["evidence_sha256"]
            if solve.get("cleared"):
                replay_args = {**args, "_waf_replayed": True}
                replay = self.execute("http_request", replay_args, ctx)
                if isinstance(replay, dict):
                    replay["_waf_handoff"] = {
                        **handoff, "replayed": True,
                        "replay_status": replay.get("status")}
                    return replay
            handoff["replayed"] = False
            result["_waf_handoff"] = handoff
            waf_decision["handoff"] = handoff
            result["_waf"] = waf_decision
        if (dedupe_key is not None and pacer is not None
                and status not in pacer.guidelines.block_statuses
                and not has_blocking_signal(canary_signals)):
            pacer.dedupe_remember(host, dedupe_key, result)
        return result

    def _identity_diff(self, args: dict[str, Any],
                       context: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.identities is None or not self.identities.names():
            return {"error": "no_identities",
                    "message": "no operator identity config is loaded"}
        raw = args.get("identities")
        if raw is None:
            names = self.identities.names()
        elif isinstance(raw, str):
            names = [part.strip() for part in raw.split(",") if part.strip()]
        else:
            names = [str(item).strip() for item in raw if str(item).strip()]
        if len(names) < 2:
            return {"error": "need_two_identities",
                    "message": "identity_diff needs at least two identities"}
        context = context or {}
        method = str(args.get("method") or "GET").upper()
        url = str(args.get("url") or "")
        responses: list[dict[str, Any]] = []
        budget_stopped = False
        for name in names:
            budget_error = self._reserve_inner(context, "http_request")
            if budget_error is not None:
                if not responses:
                    return budget_error
                budget_stopped = True
                break
            request_args: dict[str, Any] = {
                "method": method, "url": url, "identity": name}
            for key in ("headers", "body", "follow_redirects", "timeout",
                        "max_bytes", "tls_impersonate"):
                if key in args:
                    request_args[key] = args[key]
            inner_context = {**context}
            inner_context.pop("_reserve_inner_tool", None)
            result = self.execute("http_request", request_args, inner_context)
            responses.append({
                "identity": name,
                "status": result.get("status"),
                "evidence_sha256": result.get("evidence_sha256", ""),
                "byte_length": result.get("byte_length", 0),
                "error": result.get("error"),
            })
        statuses = {item["status"] for item in responses}
        digests = {item["evidence_sha256"] for item in responses}
        errors = [item for item in responses if item.get("error")]
        same_status = len(statuses) == 1 and not errors
        same_body = (len(digests) == 1 and not errors
                     and bool(next(iter(digests))))
        different = not (same_status and same_body)
        payload = {
            "run_id": self.run_id, "method": method, "url": url,
            "identities": names, "same_status": same_status,
            "same_body": same_body, "different": different,
            "budget_stopped": budget_stopped,
            "responses": responses,
        }
        self.store.append("identity.diff", payload)
        return payload

    def _auth_diff(self, args: dict[str, Any],
                   context: dict[str, Any] | None = None) -> dict[str, Any]:
        if self.identities is None or not self.identities.names():
            return {"error": "no_identities",
                    "message": "no operator identity config is loaded"}
        raw = args.get("identities")
        if raw is None:
            requested = list(self.identities.names())
        elif isinstance(raw, str):
            requested = [part.strip() for part in raw.split(",") if part.strip()]
        else:
            requested = [str(item).strip() for item in raw if str(item).strip()]
        if args.get("include_anonymous") and "anonymous" not in requested:
            requested.append("anonymous")
        if len(requested) < 2:
            return {"error": "need_two_identities",
                    "message": "auth_diff needs at least two identities"}
        resolved: list[tuple[str, str]] = []
        unknown: list[str] = []
        for name in requested:
            normalized = normalize_identity_name(name, self.identities)
            if normalized and not self.identities.has(normalized):
                unknown.append(name)
                continue
            resolved.append((name, normalized))
        if unknown:
            return {"error": "unknown_identity",
                    "message": f"unknown identities: {', '.join(unknown)}",
                    "unknown": unknown}
        method = str(args.get("method") or "GET").upper()
        url = str(args.get("url") or "")
        passthrough = ("headers", "body", "follow_redirects", "timeout",
                       "max_bytes", "tls_impersonate")
        setup_steps = args.get("setup_steps") or []
        if not isinstance(setup_steps, list) or any(
                not isinstance(step, dict) for step in setup_steps):
            return {"error": "invalid_setup_steps",
                    "message": "setup_steps must be a list of request objects"}
        denied = args.get("denied_identities") or []
        allowed = args.get("allowed_identities") or []
        if isinstance(denied, str):
            denied = [part.strip() for part in denied.split(",") if part.strip()]
        if isinstance(allowed, str):
            allowed = [part.strip() for part in allowed.split(",") if part.strip()]
        denied_names = {str(item) for item in denied}
        allowed_names = {str(item) for item in allowed}
        context = context or {}
        inner_context = {**context}
        inner_context.pop("_reserve_inner_tool", None)
        responses: list[dict[str, Any]] = []
        budget_stopped = False
        for display_name, effective_name in resolved:
            setup_results: list[dict[str, Any]] = []
            setup_errors: list[str] = []
            for step in setup_steps:
                if display_name == "anonymous" and not effective_name:
                    break  # unauthenticated baseline runs no auth setup
                budget_error = self._reserve_inner(context, "http_request")
                if budget_error is not None:
                    if not responses and not setup_results:
                        return budget_error
                    budget_stopped = True
                    break
                step_method = str(step.get("method") or "GET").upper()
                step_url = str(step.get("url") or url)
                step_args: dict[str, Any] = {
                    "method": step_method, "url": step_url,
                    "identity": effective_name or "anonymous"}
                for key in passthrough:
                    if key in step:
                        step_args[key] = step[key]
                step_result = self.execute("http_request", step_args, inner_context)
                entry = {
                    "status": step_result.get("status"),
                    "evidence_sha256": step_result.get("evidence_sha256", ""),
                    "error": step_result.get("error"),
                }
                setup_results.append(entry)
                if step_result.get("error"):
                    setup_errors.append(str(step_result.get("error")))
            if budget_stopped:
                break
            budget_error = self._reserve_inner(context, "http_request")
            if budget_error is not None:
                if not responses:
                    return budget_error
                budget_stopped = True
                break
            request_args: dict[str, Any] = {
                "method": method, "url": url,
                "identity": effective_name or "anonymous"}
            for key in passthrough:
                if key in args:
                    request_args[key] = args[key]
            result = self.execute("http_request", request_args, inner_context)
            status = result.get("status")
            success = isinstance(status, int) and 200 <= status < 300
            responses.append({
                "identity": display_name,
                "status": status,
                "success": success,
                "evidence_sha256": result.get("evidence_sha256", ""),
                "byte_length": result.get("byte_length", 0),
                "error": result.get("error"),
                "setup": setup_results,
                "setup_errors": setup_errors,
            })
        statuses = {item["status"] for item in responses}
        digests = {item["evidence_sha256"] for item in responses}
        errors = [item for item in responses if item.get("error")]
        same_status = len(statuses) == 1 and not errors
        same_body = (len(digests) == 1 and not errors
                     and bool(next(iter(digests))))
        different = not (same_status and same_body)
        by_name = {item["identity"]: item for item in responses}
        violations: list[dict[str, Any]] = []
        for name in sorted(denied_names):
            item = by_name.get(name)
            if item is not None and item.get("success"):
                violations.append({
                    "identity": name, "kind": "denied_identity_succeeded",
                    "status": item.get("status")})
        for name in sorted(allowed_names):
            item = by_name.get(name)
            if item is not None and not item.get("success"):
                violations.append({
                    "identity": name, "kind": "allowed_identity_failed",
                    "status": item.get("status"), "error": item.get("error")})
        if any(v["kind"] == "denied_identity_succeeded" for v in violations):
            verdict = "unauthorized_access"
        elif any(v["kind"] == "allowed_identity_failed" for v in violations):
            verdict = "missing_access"
        elif denied_names or allowed_names:
            verdict = "access_control_ok"
        else:
            verdict = "inconclusive"
        payload = {
            "run_id": self.run_id, "tool": "auth_diff",
            "method": method, "url": url,
            "identities": [name for name, _effective in resolved],
            "setup_steps": len(setup_steps),
            "same_status": same_status, "same_body": same_body,
            "different": different, "verdict": verdict,
            "budget_stopped": budget_stopped,
            "violations": violations,
            "accessible_by": [item["identity"] for item in responses
                              if item.get("success")],
            "responses": responses,
        }
        self.store.append("identity.diff", payload)
        return payload

    def _http_burst(self, args: dict[str, Any],
                    context: dict[str, Any] | None = None) -> dict[str, Any]:
        context = context or {}
        url = str(args.get("url") or "")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return {"error": "invalid_url", "url": url,
                    "message": "only absolute http(s) URLs are accepted"}
        try:
            raw_count = args.get("count")
            count = int(raw_count if raw_count is not None else 5)
        except (TypeError, ValueError):
            return {"error": "invalid_count", "message": "count must be an integer"}
        if count < 1:
            return {"error": "invalid_count", "message": "count must be >= 1"}
        count = min(count, MAX_BURST_REQUESTS)
        try:
            delay_ms = float(args.get("delay_ms") or 0)
        except (TypeError, ValueError):
            delay_ms = 0.0
        delay_ms = max(0.0, min(delay_ms, 5000.0))
        method = str(args.get("method") or "GET").upper()
        results: list[dict[str, Any]] = []
        budget_stopped = False
        first_error: str | None = None
        for index in range(count):
            budget_error = self._reserve_inner(context, "http_request")
            if budget_error is not None:
                if not results:
                    return budget_error
                budget_stopped = True
                break
            request_args: dict[str, Any] = {"method": method, "url": url}
            for key in ("headers", "body", "identity", "follow_redirects",
                        "timeout", "max_bytes", "tls_impersonate"):
                if key in args:
                    request_args[key] = args[key]
            inner_context = {**context}
            inner_context.pop("_reserve_inner_tool", None)
            inner_context["_no_dedupe"] = True
            result = self.execute("http_request", request_args, inner_context)
            if result.get("error"):
                if not results:
                    return result
                first_error = str(result.get("error"))
                break
            results.append({
                "index": index, "status": result.get("status"),
                "evidence_sha256": result.get("evidence_sha256", ""),
                "byte_length": result.get("byte_length", 0),
                "elapsed_seconds": result.get("elapsed_seconds"),
                "identity": result.get("identity")})
            if delay_ms and index < count - 1:
                time.sleep(delay_ms / 1000.0)
        statuses = [item["status"] for item in results
                    if item.get("status") is not None]
        digests = [item["evidence_sha256"] for item in results
                   if item.get("evidence_sha256")]
        payload = {
            "run_id": self.run_id, "method": method, "url": url,
            "requested": count, "sent": len(results),
            "budget_stopped": budget_stopped,
            "statuses": statuses,
            "unique_statuses": sorted(set(statuses)),
            "evidence_hashes": digests, "results": results,
            "error": first_error,
            "role": context.get("role"),
            "intent_id": context.get("intent_id")}
        self.store.append("http.burst", payload)
        summary = {"method": method, "url": url, "requested": count,
                   "sent": len(results), "budget_stopped": budget_stopped,
                   "statuses": statuses,
                   "unique_statuses": sorted(set(statuses)),
                   "results": results}
        if first_error:
            summary["error"] = first_error
        return summary

    def _reserve_inner(self, context: dict[str, Any],
                       tool: str) -> dict[str, Any] | None:
        reserve = context.get("_reserve_inner_tool")
        if callable(reserve):
            return reserve(tool)
        return None

    def _list_playbooks(self, args: dict[str, Any],
                        context: dict[str, Any] | None = None) -> dict[str, Any]:
        from .playbooks import builtin_playbooks
        books = builtin_playbooks()
        items = []
        for name in sorted(books):
            book = books[name]
            items.append({
                "name": book.name, "title": book.title,
                "vuln_class": book.vuln_class,
                "description": book.description,
                "preconditions": list(book.preconditions),
                "steps": [{"step_id": step.step_id, "tool": step.tool}
                          for step in book.steps],
                "step_count": len(book.steps),
                "finding_hint": book.finding_hint})
        return {"playbooks": items, "count": len(items)}

    def _run_playbook(self, args: dict[str, Any],
                      context: dict[str, Any] | None = None) -> dict[str, Any]:
        from .playbooks import PlaybookRunner, builtin_playbooks
        books = builtin_playbooks()
        name = str(args.get("name") or "").strip()
        if name not in books:
            return {"error": "unknown_playbook", "playbook": name,
                    "available": sorted(books)}
        url = str(args.get("url") or "")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return {"error": "invalid_url", "url": url,
                    "message": "only absolute http(s) URLs are accepted"}
        raw_params = args.get("params")
        params = dict(raw_params) if isinstance(raw_params, dict) else {}
        runner = PlaybookRunner(self, self.store, self.run_id)
        return runner.run(
            books[name], url=url,
            identity=str(args.get("identity") or ""),
            params=params, dry_run=bool(args.get("dry_run")),
            caller_context=context)

    def _waf_evasion_probe(self, args: dict[str, Any],
                            context: dict[str, Any] | None = None
                            ) -> dict[str, Any]:
        from .waf_evasion import probe_evasion
        url = str(args.get("url") or "")
        paths = args.get("paths")
        if isinstance(paths, str):
            paths = [paths]
        if paths is not None and (
                not isinstance(paths, list)
                or any(not isinstance(item, str) for item in paths)):
            return {"error": "invalid_paths",
                    "message": "paths must be a list of strings"}
        try:
            max_variants = int(args.get("max_variants") or 24)
            timeout = float(args.get("timeout") or 30)
        except (TypeError, ValueError):
            return {"error": "invalid_arguments",
                    "message": "max_variants and timeout must be numbers"}
        return probe_evasion(self, url, paths=paths,
                             max_variants=max_variants, timeout=timeout)

    def _attack_chain(self, args: dict[str, Any],
                      context: dict[str, Any] | None = None) -> dict[str, Any]:
        from .playbooks import derive_attack_chains
        return derive_attack_chains(self.store, self.run_id)

    def _exploit_verify(self, args: dict[str, Any],
                        context: dict[str, Any] | None = None) -> dict[str, Any]:
        """Delegate active verification through a configured, leased adapter.

        The caller must provide an existing run/claim. This bridge intentionally
        does not create a run, widen scope, mint a claim, or call a verifier
        directly without HarnessAdapter's checks.
        """
        adapter = getattr(self, "harness_adapter", None)
        if adapter is None:
            return {"error": "harness_adapter_unconfigured",
                    "tool": "exploit_verify",
                    "message": "an existing HarnessAdapter/run and claim are required"}
        ctx = context or {}
        control: dict[str, Any] = {}
        for key in ("run_id", "intent_id", "worker_id", "claim_token"):
            value = args.get(key) or ctx.get(key)
            if key == "worker_id":
                value = value or ctx.get("role")
            if key == "run_id":
                value = value or self.run_id
            if not isinstance(value, str) or not value.strip():
                return {"error": "claim_context_required", "tool": "exploit_verify",
                        "missing": key}
            control[key] = value
        if control["run_id"] != self.run_id:
            return {"error": "run_id_mismatch", "tool": "exploit_verify"}
        if not control["claim_token"].strip():
            return {"error": "claim_token_required", "tool": "exploit_verify"}

        from inspect import signature
        public_parameters = set(signature(adapter.exploit_verify).parameters)
        public_parameters.difference_update(control)
        forwarded = {key: args[key] for key in public_parameters
                     if key in args and args[key] is not None}
        if "mode" not in forwarded:
            forwarded["mode"] = str(args.get("bug_class") or "")
        try:
            return adapter.exploit_verify(**control, **forwarded)
        except Exception as exc:
            from .harness import HarnessError, HarnessScopeError
            if isinstance(exc, HarnessScopeError):
                return {"error": "scope_denied", "tool": "exploit_verify",
                        "message": str(exc)[:1000]}
            if isinstance(exc, HarnessError):
                return {"error": "verification_rejected", "tool": "exploit_verify",
                        "message": str(exc)[:1000]}
            raise

    def _recon_surface(self, args: dict[str, Any],
                       context: dict[str, Any] | None = None) -> dict[str, Any]:
        context = context or {}
        url = str(args.get("url") or "")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return {"error": "invalid_url", "url": url,
                    "message": "only absolute http(s) URLs are accepted"}
        graph = SurfaceGraph()
        base_host = parsed.netloc.lower()
        graph.add_host(base_host)
        targets = recon_probe_targets(url)
        probe_results: list[dict[str, Any]] = []
        discovery_results: list[dict[str, Any]] = []
        discovered_hosts: set[str] = set()
        fetched_urls: set[str] = set()
        budget_stopped = False

        def request_kwargs(target: dict[str, Any]) -> dict[str, Any]:
            request_args: dict[str, Any] = {
                "method": target["method"], "url": target["url"],
                "_skip_surface_ingest": True}
            for key in ("headers", "body"):
                if target.get(key) is not None:
                    request_args[key] = target[key]
            for key in ("identity", "timeout", "max_bytes"):
                if args.get(key) is not None:
                    request_args[key] = args[key]
            return request_args

        def inner_ctx() -> dict[str, Any]:
            ctx = {**context}
            ctx.pop("_reserve_inner_tool", None)
            ctx["_no_dedupe"] = True
            return ctx

        for target in targets:
            budget_error = self._reserve_inner(context, "http_request")
            if budget_error is not None:
                if not probe_results:
                    return budget_error
                budget_stopped = True
                break
            fetched_urls.add(str(target["url"]))
            result = self.execute("http_request", request_kwargs(target),
                                  inner_ctx())
            entry: dict[str, Any] = {
                "purpose": target.get("purpose", ""),
                "method": target["method"], "url": target["url"]}
            if result.get("error"):
                entry["error"] = result["error"]
                probe_results.append(entry)
                continue
            inventory = parse_response(
                str(result.get("url") or target["url"]),
                int(result.get("status") or 0),
                result.get("headers") or {},
                result.get("body") or "")
            graph.merge_inventory(inventory)
            entry.update({
                "status": result.get("status"),
                "document": inventory["document"],
                "endpoints": inventory["counts"]["endpoints"],
                "evidence_sha256": result.get("evidence_sha256", "")})
            probe_results.append(entry)
            for host in extract_hosts(str(result.get("url") or target["url"]),
                                      result.get("body") or ""):
                if self.scope.allows(host):
                    graph.add_host(host)
                    discovered_hosts.add(host)

        # Active discovery: root DOM, same-scope JS bundles (routes/config
        # hints), and config endpoints. These are not counted in the fixed
        # six-probe compatibility list.
        try:
            max_discovery = int(args.get("max_discovery_requests", 8))
        except (TypeError, ValueError):
            max_discovery = 8
        max_discovery = max(0, min(max_discovery, 12))
        if not budget_stopped and max_discovery > 0 \
                and args.get("active_recon") is not False:
            root_path = parsed.path or "/"
            root_url = f"{parsed.scheme}://{parsed.netloc}{root_path}"
            if parsed.query:
                root_url += "?" + parsed.query
            inventories: list[dict[str, Any]] = []

            def discover(purpose: str, target_url: str
                         ) -> tuple[dict[str, Any] | None, str, dict[str, Any] | None]:
                nonlocal budget_stopped
                if len(discovery_results) >= max_discovery or budget_stopped:
                    return None, "", None
                if target_url in fetched_urls:
                    return None, "", None
                budget_error = self._reserve_inner(context, "http_request")
                if budget_error is not None:
                    budget_stopped = True
                    return None, "", None
                fetched_urls.add(target_url)
                request_args = {
                    "method": "GET", "url": target_url,
                    "_skip_surface_ingest": True}
                for key in ("identity", "timeout", "max_bytes"):
                    if args.get(key) is not None:
                        request_args[key] = args[key]
                result = self.execute("http_request", request_args, inner_ctx())
                entry: dict[str, Any] = {
                    "purpose": purpose, "method": "GET", "url": target_url}
                if result.get("error"):
                    entry["error"] = result["error"]
                    discovery_results.append(entry)
                    return result, "", None
                body_text = str(result.get("body") or "")
                inventory = parse_response(
                    str(result.get("url") or target_url),
                    int(result.get("status") or 0),
                    result.get("headers") or {}, body_text)
                graph.merge_inventory(inventory)
                for host in extract_hosts(str(result.get("url") or target_url),
                                          body_text):
                    if self.scope.allows(host):
                        graph.add_host(host)
                        discovered_hosts.add(host)
                entry.update({
                    "status": result.get("status"),
                    "document": inventory["document"],
                    "endpoints": inventory["counts"]["endpoints"],
                    "evidence_sha256": result.get("evidence_sha256", "")})
                discovery_results.append(entry)
                return result, body_text, inventory

            root_result, root_body, root_inventory = discover(
                "root_dom", root_url)
            if root_inventory is not None:
                inventories.append(root_inventory)
            js_candidates: list[str] = []
            if root_result is not None and root_body:
                for asset in extract_js_assets(
                        str(root_result.get("url") or root_url),
                        root_result.get("headers") or {}, root_body):
                    asset_host = (urlsplit(asset).hostname or "").lower().rstrip(".")
                    if asset_host and self.scope.allows(asset_host) \
                            and asset not in js_candidates:
                        js_candidates.append(asset)
            js_fetched = 0
            while js_candidates and js_fetched < 4 \
                    and len(discovery_results) < max_discovery \
                    and not budget_stopped:
                asset = js_candidates.pop(0)
                js_fetched += 1
                js_result, body, js_inventory = discover("js_bundle", asset)
                if js_inventory is not None:
                    inventories.append(js_inventory)
                if js_result is None:
                    continue
                if body:
                    for extra in extract_js_assets(
                            str(js_result.get("url") or asset),
                            js_result.get("headers") or {}, body):
                        extra_host = (urlsplit(extra).hostname or "").lower().rstrip(".")
                        if extra_host and self.scope.allows(extra_host) \
                                and extra not in js_candidates \
                                and extra not in fetched_urls:
                            js_candidates.append(extra)
            config_paths: list[str] = []
            seen_config_paths: set[str] = set()
            for inventory in inventories:
                for endpoint in inventory.get("endpoints") or []:
                    if str(endpoint.get("method") or "").upper() != "GET":
                        continue
                    host = str(endpoint.get("host") or "").lower()
                    if host != base_host:
                        continue
                    path = str(endpoint.get("path") or "")
                    low = path.lower()
                    if not path or len(path) > 200:
                        continue
                    if (".json" in low or ".js" in low or "config" in low
                            or "/env" in low or "settings" in low
                            or "manifest" in low):
                        normalized = path.split("?", 1)[0]
                        if normalized not in seen_config_paths:
                            seen_config_paths.add(normalized)
                            config_paths.append(normalized)
            for fallback in ("/config.json", "/env.js", "/config.js",
                             "/api/config", "/runtime-config.js"):
                if fallback not in seen_config_paths:
                    seen_config_paths.add(fallback)
                    config_paths.append(fallback)
            config_fetched = 0
            for path in config_paths:
                if config_fetched >= 3 or len(discovery_results) >= max_discovery \
                        or budget_stopped:
                    break
                target_url = f"{parsed.scheme}://{parsed.netloc}{path}"
                if target_url in fetched_urls:
                    continue
                config_fetched += 1
                _cfg_result, body, cfg_inventory = discover("config_endpoint", target_url)
                if cfg_inventory is not None:
                    inventories.append(cfg_inventory)

        graph_dict = graph.to_dict()
        self.store.append("surface.inventory", {
            "run_id": self.run_id, "url": url, "source": "recon_surface",
            "document": "recon", "hosts": graph_dict["hosts"],
            "endpoints": graph_dict["endpoints"],
            "counts": graph_dict["counts"],
            "probes": len(probe_results),
            "discovery_requests": len(discovery_results),
            "discovered_hosts": sorted(discovered_hosts),
            "budget_stopped": budget_stopped,
            "role": context.get("role"),
            "intent_id": context.get("intent_id")})
        return {
            "url": url, "run_id": self.run_id,
            "probes": probe_results,
            "discovery": discovery_results,
            "discovered_hosts": sorted(discovered_hosts),
            "budget_stopped": budget_stopped,
            "hosts": graph_dict["hosts"],
            "endpoints": graph_dict["endpoints"],
            "endpoint_rows": graph_dict["endpoint_rows"],
            "counts": graph_dict["counts"]}

    def _oob_issue(self, args: dict[str, Any],
                   context: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.oob.issue(str(args.get("label") or ""), context or {})

    def _oob_poll(self, args: dict[str, Any],
                  context: dict[str, Any] | None = None) -> dict[str, Any]:
        context = context or {}
        url = str(args.get("url") or "")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return {"error": "invalid_url", "url": url,
                    "message": "only absolute http(s) URLs are accepted"}
        budget_error = self._reserve_inner(context, "http_request")
        if budget_error is not None:
            return budget_error
        request_args: dict[str, Any] = {"method": "GET", "url": url}
        for key in ("headers", "timeout", "max_bytes"):
            if key in args:
                request_args[key] = args[key]
        inner_context = {**context}
        inner_context.pop("_reserve_inner_tool", None)
        inner_context["_no_dedupe"] = True
        result = self.execute("http_request", request_args, inner_context)
        if result.get("error"):
            return result
        digest = str(result.get("evidence_sha256") or "")
        blob = self.store.get_evidence(digest) if digest else None
        if blob is None:
            return {"error": "oob_feed_evidence_missing", "url": url,
                    "evidence_sha256": digest}
        correlation = self.oob.correlate(
            blob, evidence_sha256=digest, url=url, context=context)
        self.store.append("oob.poll", {
            "run_id": self.run_id, "url": url,
            "status": result.get("status"), "evidence_sha256": digest,
            "count": correlation["count"], "new": correlation["new"],
            "matches": correlation["matches"],
            "role": context.get("role"),
            "intent_id": context.get("intent_id")})
        return {"url": url, "status": result.get("status"),
                "evidence_sha256": digest,
                "matches": correlation["matches"],
                "count": correlation["count"],
                "new": correlation["new"]}

    def _credential_status(self, args: dict[str, Any],
                           context: dict[str, Any] | None = None) -> dict[str, Any]:
        """Expose credential/header/mailbox metadata ONLY (never raw secret values)."""
        broker = getattr(self, "credential_broker", None)
        if broker is not None:
            return broker.agent_metadata()
        header_names = sorted({
            self.identify[0],
            *(getattr(self, "extra_headers", None) or {}).keys(),
        })
        return {
            "credentials": [],
            "headers": [{"name": name, "secret": False} for name in header_names],
            "mailbox": {
                "configured": getattr(self, "imap_client", None) is not None,
                "read_only": True,
            },
            "subagent_raw_access": False,
        }

    def _inbox_alias(self, args: dict[str, Any],
                     context: dict[str, Any] | None = None) -> dict[str, Any]:
        client = getattr(self, "imap_client", None)
        if client is None:
            return {"error": "imap_not_configured",
                    "message": "configure a read-only IMAP mailbox in the vault "
                               "(--mailbox or --program) before using inbox tools"}
        return client.generate_alias(str(args.get("tag") or ""))

    def _inbox_find_verification(self, args: dict[str, Any],
                                 context: dict[str, Any] | None = None) -> dict[str, Any]:
        client = getattr(self, "imap_client", None)
        if client is None:
            return {"error": "imap_not_configured",
                    "message": "configure a read-only IMAP mailbox in the vault "
                               "(--mailbox or --program) before using inbox tools"}
        ctx = context or {}
        to_address = str(args.get("to_address") or "")
        sender = str(args.get("sender") or "")
        subject_contains = str(args.get("subject_contains") or "")
        raw_since = args.get("since_seconds")
        since_seconds = float(raw_since) if raw_since is not None else 900.0
        raw_wait = args.get("wait_seconds")
        wait_seconds = max(0.0, min(float(raw_wait) if raw_wait is not None else 0.0, 30.0))
        if wait_seconds > 0:
            result = client.wait_for_verification(
                to_address=to_address, sender=sender,
                subject_contains=subject_contains,
                since_seconds=since_seconds,
                timeout_seconds=wait_seconds,
                scope=self.scope,
            )
        else:
            result = client.find_verification(
                to_address=to_address, sender=sender,
                subject_contains=subject_contains,
                since_seconds=since_seconds,
                scope=self.scope,
            )
        self.store.append("imap.verification_checked", {
            "run_id": self.run_id,
            "mailbox": result.get("mailbox", ""),
            "found": bool(result.get("found")),
            "count": int(result.get("count") or 0),
            "read_only": True,
            "role": ctx.get("role"),
            "intent_id": ctx.get("intent_id"),
        })
        return result

    def _inbox_triager_updates(self, args: dict[str, Any],
                               context: dict[str, Any] | None = None) -> dict[str, Any]:
        client = getattr(self, "imap_client", None)
        if client is None:
            return {"error": "imap_not_configured",
                    "message": "configure a read-only IMAP mailbox in the vault "
                               "(--mailbox or --program) before using inbox tools"}
        raw_senders = args.get("senders") or []
        senders = ([str(s) for s in raw_senders if str(s).strip()]
                   if isinstance(raw_senders, list) else [])
        max_messages = int(args.get("max_messages") or 50)
        return client.sync_triager_updates(
            store=self.store,
            run_id=self.run_id,
            senders=senders,
            max_messages=max_messages,
        )
