"""Sync the bundled host-agent prompts (LASR hunter skill/agent files).

A stale copy of the hunter skill in ``~/.agents/skills/lasr-hunter`` (or the
Claude/OpenCode agent file) teaches agents an older tool list: they never
call ``payload_lookup``/``compose_payload``/``research_knowledge`` and think
the harness has N-6 tools. This module ships the current prompts inside the
LASR package and installs/refreshes them on demand (``lasr skills sync``).
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

# rel path inside the package data dir -> default destination under $HOME
HOST_PROMPT_TARGETS: tuple[tuple[str, str, str], ...] = (
    ("antigravity/SKILL.md", ".agents/skills/lasr-hunter/SKILL.md",
     "Antigravity / agentskills skill"),
    ("claude_code/lasr-hunter.md", ".claude/agents/lasr-hunter.md",
     "Claude Code agent"),
    ("opencode/lasr-hunter.md", ".config/opencode/agent/lasr-hunter.md",
     "OpenCode agent"),
    ("lasr-harness-driver/SKILL.md",
     ".config/lasr/skills/lasr-harness-driver/SKILL.md",
     "LASR harness driver skill"),
)

_BUNDLE_DIR = Path(__file__).resolve().parent / "data" / "host_agents"


def bundled_host_prompt(rel_path: str) -> str:
    """Return the bundled prompt text for ``rel_path`` (raises if missing)."""
    target = _BUNDLE_DIR / rel_path
    if not target.is_file():
        raise FileNotFoundError(f"bundled host prompt not found: {target}")
    return target.read_text(encoding="utf-8")


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def host_prompt_status(home: str | Path | None = None) -> list[dict[str, Any]]:
    """Compare bundled prompts with the copies installed under ``home``."""
    root = Path(home).expanduser() if home is not None else Path.home()
    out: list[dict[str, Any]] = []
    for rel_path, dest, label in HOST_PROMPT_TARGETS:
        target = root / dest
        try:
            bundled = bundled_host_prompt(rel_path)
        except FileNotFoundError as exc:
            out.append({
                "prompt": rel_path, "label": label, "target": str(target),
                "bundled": False, "exists": target.is_file(),
                "up_to_date": False, "error": str(exc),
            })
            continue
        exists = target.is_file()
        current = target.read_text(encoding="utf-8", errors="replace") if exists else ""
        out.append({
            "prompt": rel_path,
            "label": label,
            "target": str(target),
            "bundled": True,
            "exists": exists,
            "up_to_date": exists and current == bundled,
            "bundled_sha256": _sha256(bundled),
            "current_sha256": _sha256(current) if exists else None,
        })
    return out


def sync_host_prompts(
    home: str | Path | None = None,
    *,
    existing_only: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Install/refresh bundled host prompts under ``home``.

    Never deletes anything; only writes when content differs. With
    ``existing_only`` only prompts that are already installed are refreshed.
    """
    root = Path(home).expanduser() if home is not None else Path.home()
    results: list[dict[str, Any]] = []
    for status in host_prompt_status(root):
        prompt = status["prompt"]
        target = Path(status["target"])
        if not status.get("bundled"):
            results.append({**status, "action": "missing_bundle"})
            continue
        if status["exists"] and status["up_to_date"]:
            results.append({**status, "action": "unchanged"})
            continue
        if existing_only and not status["exists"]:
            results.append({**status, "action": "skipped_absent"})
            continue
        action = ("would_install" if not status["exists"] else "would_update") \
            if dry_run else ("installed" if not status["exists"] else "updated")
        if not dry_run:
            bundled = bundled_host_prompt(prompt)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(bundled, encoding="utf-8")
        results.append({**status, "action": action})
    changed = [r for r in results if r["action"] in {"installed", "updated"}]
    return {
        "home": str(root),
        "dry_run": bool(dry_run),
        "existing_only": bool(existing_only),
        "changed": len(changed),
        "results": results,
    }


def bundled_tool_count_hint() -> str | None:
    """Return the bundled skill's declared tool count string, if any."""
    try:
        text = bundled_host_prompt("antigravity/SKILL.md")
    except FileNotFoundError:
        return None
    import re

    match = re.search(r"## Tools \((\d+) total\)", text)
    return match.group(1) if match else None
