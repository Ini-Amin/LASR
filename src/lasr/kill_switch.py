"""Global file-based kill switch for immediate stop across all LASR workers.

Touching ``~/.lasr/KILL`` (or the path in ``LASR_KILL_SWITCH_PATH``) halts new
network requests, browser actions, shell commands, and harness worker steps
within milliseconds without needing process signals or database locks.
"""
from __future__ import annotations

import argparse
import contextlib
import json
import os
import time
from pathlib import Path
from typing import Any


class KillSwitchActive(RuntimeError):
    """Raised when the global LASR kill-switch file is present."""

    def __init__(self, path: Path, reason: str = "", context: str = ""):
        self.path = path
        self.reason = reason
        self.context = context
        parts = [f"LASR kill switch is active ({path})"]
        if context:
            parts.append(f"during {context}")
        if reason:
            parts.append(f": {reason}")
        super().__init__(" ".join(parts))


def kill_switch_path(override: str | Path | None = None) -> Path:
    if override is not None and str(override).strip():
        return Path(override).expanduser()
    env = os.environ.get("LASR_KILL_SWITCH_PATH", "").strip()
    if env:
        return Path(env).expanduser()
    return Path.home() / ".lasr" / "KILL"


def is_kill_switch_active(override: str | Path | None = None) -> bool:
    return os.path.exists(kill_switch_path(override))


def kill_switch_status(override: str | Path | None = None) -> dict[str, Any]:
    path = kill_switch_path(override)
    active = path.exists()
    reason = ""
    engaged_at: float | None = None
    if active:
        with contextlib.suppress(OSError):
            st = path.stat()
            engaged_at = float(st.st_mtime)
        with contextlib.suppress(OSError):
            reason = path.read_text(encoding="utf-8", errors="replace").strip()[:300]
    return {
        "active": active,
        "path": str(path),
        "reason": reason,
        "engaged_at": engaged_at,
    }


def engage_kill_switch(
    reason: str = "",
    *,
    override: str | Path | None = None,
) -> dict[str, Any]:
    path = kill_switch_path(override)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with contextlib.suppress(OSError):
        os.chmod(path.parent, 0o700)
    text = str(reason or "").strip()[:300]
    if not text:
        text = f"engaged at {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}"
    fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (text + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)
    return kill_switch_status(path)


def clear_kill_switch(override: str | Path | None = None) -> dict[str, Any]:
    path = kill_switch_path(override)
    cleared = False
    try:
        path.unlink()
        cleared = True
    except FileNotFoundError:
        cleared = False
    return {**kill_switch_status(path), "cleared": cleared}


def assert_not_killed(
    context: str = "",
    *,
    override: str | Path | None = None,
) -> None:
    """Fast O(1) guard that aborts immediately when the kill switch is active."""
    path = kill_switch_path(override)
    if os.path.exists(path):
        reason = ""
        with contextlib.suppress(OSError):
            reason = path.read_text(encoding="utf-8", errors="replace").strip()[:200]
        raise KillSwitchActive(path, reason=reason, context=context)


def add_kill_switch_subcommand(sub: argparse._SubParsersAction[Any]) -> None:
    ks = sub.add_parser(
        "kill-switch",
        help="check, engage, or clear the global ~/.lasr/KILL emergency stop",
    )
    ksub = ks.add_subparsers(dest="kill_switch_command", required=True)

    for action_name, help_text in (
        ("status", "show whether the global kill switch is active"),
        ("engage", "create ~/.lasr/KILL to halt all active LASR workers"),
        ("clear", "remove ~/.lasr/KILL to resume LASR operations"),
    ):
        p = ksub.add_parser(action_name, help=help_text)
        p.add_argument("--path", default=None,
                       help="override kill-switch file path")
        if action_name == "engage":
            p.add_argument("--reason", default="",
                           help="optional reason recorded inside the kill file")
        p.add_argument("--json", action="store_true")


def cmd_kill_switch(args: argparse.Namespace) -> None:
    action = str(args.kill_switch_command)
    override = getattr(args, "path", None)
    if action == "engage":
        payload = engage_kill_switch(
            reason=str(getattr(args, "reason", "") or ""),
            override=override,
        )
    elif action == "clear":
        payload = clear_kill_switch(override=override)
    else:
        payload = kill_switch_status(override=override)
    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    state = "ACTIVE" if payload["active"] else "inactive"
    line = f"kill-switch: {state} ({payload['path']})"
    if payload.get("reason"):
        line += f" — {payload['reason']}"
    print(line)
