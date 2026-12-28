"""Enforcement probe for reCAPTCHA-protected endpoints.

A minted token proves nothing on its own. The reportable condition is a target
that accepts submissions it must reject: no token at all, a garbage token, a
token reused a second time, a token minted for a different action, or an
expired token. ``probe`` runs those submissions through the normal LASR
``http_request`` path, so every one of them is scope-checked, paced, and
stored as evidence with a digest the operator can quote.

The negative control is the first submission: a request with no token. If the
app accepts that, the endpoint has no captcha enforcement and nothing else
measured here means anything. If the control is rejected and a real token is
accepted, the endpoint enforces and the token path works.
"""
from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Callable, Iterable

from .captcha import (DEFAULT_FAILURE_MARKERS, CaptchaVault, classify_submission,
                      enforcement_verdicts, inject_token, token_metadata)

DEFAULT_TEMPLATE = {"g-recaptcha-response": "{{token}}"}

PROBE_ORDER: tuple[str, ...] = (
    "control", "no_token", "token", "garbage_token", "token_reuse",
    "action_mismatch", "expired_token")


class _Capture:
    """Wrap an http callable to capture request bodies without tokens."""

    def __init__(self, call: Callable[..., dict[str, Any]]):
        self._call = call
        self.bodies: list[dict[str, Any]] = []

    def __call__(self, **kwargs: Any) -> dict[str, Any]:
        body = kwargs.get("body")
        if body is not None:
            self.bodies.append({
                "method": str(kwargs.get("method") or "POST").upper(),
                "url": str(kwargs.get("url") or ""),
                "body_sha256": hashlib.sha256(
                    str(body).encode("utf-8")).hexdigest(),
                "body_length": len(str(body)),
            })
        return self._call(**kwargs)


def _render_body(template: Any, replacements: dict[str, str]) -> str:
    """Render a JSON or form template with placeholder replacement.

    A template may be a dict (serialized to JSON), a JSON string, or a form
    string. ``{{name}}`` placeholders are substituted in a single pass so a
    value containing ``{{`` cannot recurse.
    """
    text = json.dumps(template) if isinstance(template, dict) else str(template or "")
    for key, value in replacements.items():
        text = text.replace("{{" + key + "}}", value)
    return text


def _json_template(template: Any, field: str) -> str:
    """Normalize the probe default into a JSON body with a real field name."""
    if isinstance(template, dict):
        return _render_body(template, {})
    text = str(template or "")
    if text.strip():
        return text
    return json.dumps({field: "{{token}}"}, separators=(",", ":"))


def _submission_name(name: str) -> str:
    return name if name in PROBE_ORDER else f"extra:{name}"


def probe_endpoint(
    url: str, *,
    method: str = "POST",
    body_template: Any = None,
    field: str = "g-recaptcha-response",
    vault: CaptchaVault | None = None,
    http: Callable[..., dict[str, Any]] | None = None,
    identity: str = "",
    success_markers: Iterable[str] = (),
    failure_markers: Iterable[str] = DEFAULT_FAILURE_MARKERS,
    headers: dict[str, str] | None = None,
    now: float | None = None,
    mismatch_token: str = "",
    expired_token: str = "",
) -> dict[str, Any]:
    """Run the enforcement matrix against one endpoint.

    ``http`` must accept the ``http_request`` tool keyword shape (method, url,
    body, headers, identity) and return its result dict. The caller supplies the
    real executor so evidence is stored by LASR, not here.

    ``mismatch_token`` and ``expired_token`` are operator-supplied extras: a
    token minted for a different action, and one past its TTL. When they are
    empty those two rows are recorded as ``not_tested`` instead of guessed.
    """
    if http is None:
        raise ValueError("probe_endpoint needs an http callable bound to the executor")
    from urllib.parse import urlsplit
    host = (urlsplit(str(url or "")).hostname or "").lower()
    if not host:
        raise ValueError("probe_endpoint needs an absolute http(s) URL")
    template = _json_template(body_template, field)
    vault = vault or CaptchaVault()
    meta = vault.metadata(host, now=now)
    capture = _Capture(http)
    submissions: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []

    def submit(name: str, *, token: str = "", use_vault: bool = False,
               raw_body: str | None = None, extra: dict[str, Any] | None = None
               ) -> None:
        if raw_body is None:
            replacements = {"token": token}
            body = _render_body(template, replacements)
            if use_vault:
                try:
                    body, _mode = inject_token(body, field, token)
                except Exception:
                    pass
        else:
            body = raw_body
        kwargs: dict[str, Any] = {"method": method.upper(), "url": url,
                                  "body": body, "headers": dict(headers or {})}
        if identity:
            kwargs["identity"] = identity
        started = time.monotonic()
        try:
            result = capture(**kwargs)
        except Exception as exc:  # transport failure is a recorded outcome
            result = {"error": f"{type(exc).__name__}: {exc}"}
        elapsed = round(time.monotonic() - started, 3)
        body_text = str(result.get("body") or "")
        status = result.get("status")
        verdict = classify_submission(status, body_text,
                                      success_markers=success_markers,
                                      failure_markers=failure_markers)
        item = {
            "name": _submission_name(name),
            "status": status,
            **{k: verdict[k] for k in ("accepted", "reason",
                                       "success_marker", "failure_marker")},
            "elapsed_seconds": elapsed,
            "evidence_sha256": str(result.get("evidence_sha256") or ""),
            "error": result.get("error"),
        }
        if extra:
            item.update(extra)
        submissions.append(item)
        evidence.append({
            "name": item["name"], "status": status,
            "body_sha256": hashlib.sha256(body_text.encode("utf-8")).hexdigest(),
            "evidence_sha256": item["evidence_sha256"],
            "response_bytes": len(body_text)})

    submit("control", raw_body=_render_body(template, {"token": ""}))
    submit("no_token", raw_body=_render_body(template, {"token": ""}))

    live_token = vault.get(host, now=now)
    if live_token:
        submit("token", token=live_token, use_vault=True)
    else:
        submissions.append({
            "name": "token", "status": None, "accepted": None,
            "reason": "no_live_token", "evidence_sha256": "", "error": None})

    submit("garbage_token", raw_body=_render_body(
        template, {"token": "lasr-garbage-token-0000000000000000"}))

    if live_token:
        submit("token_reuse", token=live_token, use_vault=True)
    else:
        submissions.append({
            "name": "token_reuse", "status": None, "accepted": None,
            "reason": "no_live_token", "evidence_sha256": "", "error": None})

    if mismatch_token:
        # A token minted for a different action (or another sitekey) must fail
        # siteverify. Reuse here is the whole point of the row.
        reused = CaptchaVault()
        try:
            reused.store(host, mismatch_token, action="lasr_probe_mismatch")
        except Exception:
            pass
        submit("action_mismatch", raw_body=_render_body(
            template, {"token": mismatch_token}))
    else:
        submissions.append({
            "name": "action_mismatch", "status": None, "accepted": None,
            "reason": "not_tested", "evidence_sha256": "", "error": None})

    if expired_token:
        submit("expired_token", raw_body=_render_body(
            template, {"token": expired_token}))
    else:
        submissions.append({
            "name": "expired_token", "status": None, "accepted": None,
            "reason": "not_tested", "evidence_sha256": "", "error": None})

    verdict = enforcement_verdicts(submissions)
    return {
        "url": url, "host": host, "method": method.upper(),
        "field": field,
        "token": {k: v for k, v in (meta or {}).items()},
        "verdict": verdict["verdict"],
        "confidence": verdict["confidence"],
        "all_fired": verdict["all_fired"],
        "control_rejected": verdict["control_rejected"],
        "submissions": submissions,
        "requests": capture.bodies,
        "evidence": evidence,
        "note": verdict["note"],
    }
