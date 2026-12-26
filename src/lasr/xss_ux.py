"""Friendly UX layer for lasr xss-scan: presets and summary card."""

from __future__ import annotations
from typing import Any

from .output import terminal_safe

PRESETS = ("quick", "deep", "bounty")


def expand_preset(args: Any) -> list[str]:
    """Apply preset to argparse namespace, return human lines.
    Explicit opt-ins already set are kept; preset never enables
    register or blind (account creation / callback planting)."""
    preset = getattr(args, "preset", "") or ""
    if not preset:
        return []
    lines = [f"preset={preset}"]
    if preset == "quick":
        lines.append("lanes: reflected + DOM + POST-reflected + postMessage")
        return lines
    # deep and bounty plant persistent content
    for field in ("stored", "api_stored", "graphql_stored", "upload", "headers"):
        if hasattr(args, field):
            setattr(args, field, True)
    if hasattr(args, "hidden_params"):
        args.hidden_params = True
    if hasattr(args, "path_append"):
        args.path_append = True
    lines.append("lanes: quick + stored + api-stored + graphql + upload + headers")
    lines.append(
        "WARNING: deep/bounty plant persistent content on the target; "
        "cleanup is attempted and reported per plant"
    )
    lines.append("register/blind NOT enabled by preset (explicit flags only)")
    if preset == "bounty":
        if getattr(args, "rate", 5.0) > 2.0:
            args.rate = 2.0
        if getattr(args, "dom_tabs", 4) > 2:
            args.dom_tabs = 2
        lines.append(f"conservative: rate={args.rate}/s dom_tabs={args.dom_tabs}")
        lines.append(
            "identification header stays on; check program rules "
            "for rate, stored planting, and account creation"
        )
    return lines


def summary_card(report: dict[str, Any], json_path: Any, md_path: Any) -> str:
    stats = report.get("stats") or {}
    confirmed = report.get("confirmed") or []
    lines = [
        "",
        "=" * 56,
        "LASR XSS SCAN SUMMARY",
        "=" * 56,
        f"confirmed : {stats.get('confirmed', len(confirmed))}",
        f"suspect   : {stats.get('suspect', 0)}",
        f"reflected : {stats.get('reflected', 0)}",
        f"requests  : {stats.get('requests', 0)}  "
        f"browser confirms: {stats.get('browser_confirms', 0)}",
    ]
    for f in confirmed:
        lines.append(
            f"  CONFIRMED {f.get('type', 'reflected')} "
            f"{terminal_safe(f.get('parameter'))} "
            f"{terminal_safe(f.get('probe_url') or f.get('url'))}"
        )
        if f.get("screenshot"):
            lines.append(f"    screenshot: {f['screenshot']}")
    lines += [f"report json: {json_path}", f"report md  : {md_path}", "=" * 56]
    return "\n".join(lines)
