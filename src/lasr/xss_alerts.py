"""Confirmed-finding alerts for the XSS scanner: Telegram + webhook.

Standalone module; the coordinator wires it into ``xss_scan`` /
``cli.py``. Suggested wiring (not done here, other lanes own the
scanner parser)::

    from .xss_alerts import (add_alert_arguments,
                             alert_config_from_args,
                             send_confirmed_alerts)
    add_alert_arguments(scan_parser)          # --alert-telegram etc.
    # after write_reports(report, out_dir) in cmd_xss_scan:
    results = send_confirmed_alerts(
        report, alert_config_from_args(args))
    for result in results:                    # token-free by design
        print(f"alert {result['channel']}: {result['status']}")

Safety rules:

- Only findings with ``status == "confirmed"`` are ever sent.
  Reflected and suspect findings stay in the report.
- The Telegram bot token and chat id come from the environment
  (``LASR_TELEGRAM_BOT_TOKEN`` / ``LASR_TELEGRAM_CHAT_ID``) or an
  explicit config object. They are never logged, never put in
  results, error messages, or ``repr`` output. The webhook URL can
  carry a secret path, so results name only its host.
- ``dry_run`` builds the exact messages and sends nothing.
- Alert failures never raise into the scan: each attempt returns a
  result dict with ``status`` sent / dry-run / skipped / error.
"""
from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

ENV_TELEGRAM_TOKEN = "LASR_TELEGRAM_BOT_TOKEN"
ENV_TELEGRAM_CHAT = "LASR_TELEGRAM_CHAT_ID"
ENV_TELEGRAM_API_BASE = "LASR_TELEGRAM_API_BASE"
ENV_WEBHOOK_URL = "LASR_XSS_WEBHOOK_URL"
DEFAULT_TELEGRAM_API_BASE = "https://api.telegram.org"
MAX_TELEGRAM_CHARS = 4096
IDENTIFY_HEADER = ("X-Bug-Bounty", "Ini-Amin")

# Finding keys copied into alerts. Deliberately a whitelist so a
# future finding field (cookies, headers, tokens) cannot leak by
# accident.
ALERT_FINDING_KEYS = (
    "type", "status", "url", "render_url", "page_url", "parameter",
    "location", "payload_name", "nonce", "contexts", "screenshot",
    "cleanup_status", "timestamp",
)


@dataclass
class AlertConfig:
    telegram: bool = False
    webhook: bool = False
    dry_run: bool = False
    timeout: float = 10.0
    # Secrets: excluded from repr, never serialized.
    telegram_token: str = field(default="", repr=False)
    telegram_chat_id: str = field(default="", repr=False)
    telegram_api_base: str = DEFAULT_TELEGRAM_API_BASE
    webhook_url: str = field(default="", repr=False)

    @classmethod
    def from_env(cls, *, telegram: bool = False, webhook: bool = False,
                 dry_run: bool = False, timeout: float = 10.0,
                 environ: dict[str, str] | None = None) -> "AlertConfig":
        env = os.environ if environ is None else environ
        return cls(
            telegram=telegram, webhook=webhook, dry_run=dry_run,
            timeout=timeout,
            telegram_token=env.get(ENV_TELEGRAM_TOKEN, ""),
            telegram_chat_id=env.get(ENV_TELEGRAM_CHAT, ""),
            telegram_api_base=env.get(
                ENV_TELEGRAM_API_BASE, DEFAULT_TELEGRAM_API_BASE),
            webhook_url=env.get(ENV_WEBHOOK_URL, ""))

    def public(self) -> dict[str, Any]:
        """Config summary safe for reports and logs."""
        return {
            "telegram": self.telegram,
            "telegram_configured": bool(
                self.telegram_token and self.telegram_chat_id),
            "webhook": self.webhook,
            "webhook_host": urlsplit(self.webhook_url).hostname or "",
            "dry_run": self.dry_run,
        }


def _scrub(text: str, config: AlertConfig) -> str:
    """Remove secret values from any string headed for output."""
    out = str(text)
    for secret in (config.telegram_token, config.telegram_chat_id,
                   config.webhook_url):
        if secret:
            out = out.replace(secret, "<redacted>")
    return out


def confirmed_findings(
        report_or_findings: Any) -> list[dict[str, Any]]:
    """Confirmed findings only, from a report dict or a finding list."""
    if isinstance(report_or_findings, dict):
        pool: list[Any] = []
        for key in ("confirmed", "findings"):
            value = report_or_findings.get(key)
            if isinstance(value, list):
                pool.extend(value)
        # A report also carries suspect/reflected lists; they are
        # filtered out below by status, but do not even pool them.
    elif isinstance(report_or_findings, Iterable):
        pool = list(report_or_findings)
    else:
        pool = []
    return [f for f in pool if isinstance(f, dict)
            and f.get("status") == "confirmed"]


def sanitize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    return {key: finding[key] for key in ALERT_FINDING_KEYS
            if finding.get(key) not in (None, "", [])}


def format_telegram_message(finding: dict[str, Any],
                            report: dict[str, Any] | None = None) -> str:
    lines = ["LASR XSS confirmed"]
    if report and report.get("seeds"):
        lines.append(f"Seeds: {', '.join(map(str, report['seeds']))}")
    lines.append(f"Type: {finding.get('type') or 'xss'}")
    lines.append(f"URL: {finding.get('render_url') or finding.get('url')}")
    if finding.get("parameter"):
        lines.append(f"Parameter: {finding['parameter']} "
                     f"({finding.get('location') or ''})")
    if finding.get("payload_name"):
        lines.append(f"Payload: {finding['payload_name']}")
    if finding.get("nonce"):
        lines.append(f"Nonce: {finding['nonce']}")
    if finding.get("cleanup_status"):
        lines.append(f"Cleanup: {finding['cleanup_status']}")
    text = "\n".join(lines)
    return text[:MAX_TELEGRAM_CHARS]


def webhook_payload(finding: dict[str, Any],
                    report: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "event": "lasr.xss.confirmed",
        "sent_at": datetime.now(timezone.utc).isoformat(),
        "tool": (report or {}).get("tool") or "lasr xss-scan",
        "seeds": list((report or {}).get("seeds") or []),
        "finding": sanitize_finding(finding),
    }


def _post_json(url: str, payload: dict[str, Any], *, timeout: float,
               opener: Callable[..., Any] | None = None) -> int:
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json",
                 IDENTIFY_HEADER[0]: IDENTIFY_HEADER[1]})
    open_fn = opener or urllib.request.urlopen
    with open_fn(request, timeout=timeout) as response:
        return int(getattr(response, "status", 200) or 200)


def send_confirmed_alerts(
        report_or_findings: Any, config: AlertConfig, *,
        opener: Callable[..., Any] | None = None) -> list[dict[str, Any]]:
    """Send one alert per confirmed finding per enabled channel.

    Returns one result dict per attempt:
    ``{channel, status, finding_url, detail}`` where status is
    ``sent``, ``dry-run``, ``skipped``, or ``error``. Never raises
    for network or config problems, and never includes secrets.
    """
    report = report_or_findings if isinstance(
        report_or_findings, dict) else None
    findings = confirmed_findings(report_or_findings)
    results: list[dict[str, Any]] = []
    if not (config.telegram or config.webhook):
        return results
    for finding in findings:
        url = str(finding.get("render_url") or finding.get("url") or "")
        if config.telegram:
            results.append(_send_telegram(
                finding, report, config, url, opener))
        if config.webhook:
            results.append(_send_webhook(
                finding, report, config, url, opener))
    return results


def _result(channel: str, status: str, url: str,
            detail: str = "") -> dict[str, Any]:
    return {"channel": channel, "status": status,
            "finding_url": url, "detail": detail}


def _send_telegram(finding: dict[str, Any], report: dict[str, Any] | None,
                   config: AlertConfig, url: str,
                   opener: Callable[..., Any] | None) -> dict[str, Any]:
    if not (config.telegram_token and config.telegram_chat_id):
        return _result("telegram", "skipped", url,
                       f"set {ENV_TELEGRAM_TOKEN} and "
                       f"{ENV_TELEGRAM_CHAT}")
    message = format_telegram_message(finding, report)
    if config.dry_run:
        return _result("telegram", "dry-run", url, message)
    endpoint = (f"{config.telegram_api_base.rstrip('/')}"
                f"/bot{config.telegram_token}/sendMessage")
    try:
        status = _post_json(
            endpoint,
            {"chat_id": config.telegram_chat_id, "text": message,
             "disable_web_page_preview": True},
            timeout=config.timeout, opener=opener)
    except Exception as exc:  # network, HTTP, timeout: report, scrub
        return _result("telegram", "error", url,
                       _scrub(f"{type(exc).__name__}: {exc}", config))
    if status >= 400:
        return _result("telegram", "error", url, f"http {status}")
    return _result("telegram", "sent", url, f"http {status}")


def _send_webhook(finding: dict[str, Any], report: dict[str, Any] | None,
                  config: AlertConfig, url: str,
                  opener: Callable[..., Any] | None) -> dict[str, Any]:
    host = urlsplit(config.webhook_url).hostname or ""
    if not config.webhook_url or urlsplit(
            config.webhook_url).scheme not in ("http", "https"):
        return _result("webhook", "skipped", url,
                       f"set {ENV_WEBHOOK_URL} to an http(s) URL")
    payload = webhook_payload(finding, report)
    if config.dry_run:
        return _result("webhook", "dry-run", url,
                       json.dumps(payload, sort_keys=True))
    try:
        status = _post_json(config.webhook_url, payload,
                            timeout=config.timeout, opener=opener)
    except Exception as exc:
        return _result("webhook", "error", url,
                       _scrub(f"{type(exc).__name__}: {exc} "
                              f"(host {host})", config))
    if status >= 400:
        return _result("webhook", "error", url,
                       f"http {status} (host {host})")
    return _result("webhook", "sent", url, f"http {status} (host {host})")


# ---------------------------------------------------------------------------
# Coordinator CLI wiring helpers
# ---------------------------------------------------------------------------

def add_alert_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--alert-telegram", action="store_true",
        help=f"send confirmed findings to Telegram "
             f"(token/chat from {ENV_TELEGRAM_TOKEN} / "
             f"{ENV_TELEGRAM_CHAT} env, never logged)")
    parser.add_argument(
        "--alert-webhook", action="store_true",
        help=f"POST confirmed findings as JSON to {ENV_WEBHOOK_URL}")
    parser.add_argument(
        "--alert-dry-run", action="store_true",
        help="build alert messages and print them, send nothing")


def alert_config_from_args(args: argparse.Namespace) -> AlertConfig:
    return AlertConfig.from_env(
        telegram=bool(getattr(args, "alert_telegram", False)),
        webhook=bool(getattr(args, "alert_webhook", False)),
        dry_run=bool(getattr(args, "alert_dry_run", False)))
