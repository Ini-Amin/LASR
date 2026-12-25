"""LASR product identity: banner, tagline, palette. Whole product, not one lane."""

from __future__ import annotations

import os
import sys

from . import __version__

TAGLINE = "evidence-verified hackbot runtime"
LANES_LINE = "hunt | xss | dashboard | analyze | knowledge | labs | setup"

BANNER_LINES = [
    r"  _        _    ____  ____  ",
    r" | |      / \  / ___||  _ \ ",
    r" | |     / _ \ \___ \| |_) |",
    r" | |___ / ___ \ ___) |  _ < ",
    " |_____/_/   \\_\\____/|_| \\_\\",
]

# ANSI palette: cyan brand, green confirmed, amber running, dim secondary.
COLORS = {
    "brand": "\033[36m",
    "ok": "\033[32m",
    "warn": "\033[33m",
    "dim": "\033[2m",
    "bold": "\033[1m",
    "reset": "\033[0m",
}


def use_color(stream=None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def paint(text: str, color: str, stream=None) -> str:
    if not use_color(stream):
        return text
    return f"{COLORS[color]}{text}{COLORS['reset']}"


def banner(color: bool | None = None) -> str:
    """Full identity banner, fits 80 columns."""
    lines = list(BANNER_LINES)
    lines.append(f"  LASR v{__version__}  {TAGLINE}")
    lines.append(f"  {LANES_LINE}")
    text = "\n".join(lines)
    if color is None:
        color = use_color()
    if color:
        head = "\n".join(BANNER_LINES)
        rest = "\n".join(lines[len(BANNER_LINES):])
        return (f"{COLORS['brand']}{COLORS['bold']}{head}{COLORS['reset']}\n"
                f"{COLORS['dim']}{rest}{COLORS['reset']}")
    return text


def compact_header(lane: str = "") -> str:
    suffix = f" {lane}" if lane else ""
    return f"LASR v{__version__}{suffix}  {TAGLINE}"
