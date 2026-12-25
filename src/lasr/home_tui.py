"""Interactive LASR home TUI (stdlib curses). XSS is one lane of the product."""

from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from . import __version__
from .identity import banner

MENU = [
    ("hunt", "Hunt", "autonomous planner/worker hunt on an in-scope target"),
    ("xss", "XSS Scan", "deterministic XSS lane with canary confirmation"),
    ("eval", "XSS Eval", "ground-truth eval, precision/recall/F1"),
    ("dashboard", "Dashboard", "live ledger, approvals, steering (loopback)"),
    ("status", "Status / Sessions", "recent hunt runs from the event store"),
    ("quit", "Quit", "exit LASR"),
]
PRESETS = ["quick", "deep", "bounty"]


@dataclass
class MenuState:
    index: int = 0
    preset_index: int = 2  # bounty default

    def move(self, delta: int) -> None:
        self.index = (self.index + delta) % len(MENU)

    def move_preset(self, delta: int) -> None:
        self.preset_index = (self.preset_index + delta) % len(PRESETS)

    @property
    def selected(self) -> str:
        return MENU[self.index][0]

    @property
    def preset(self) -> str:
        return PRESETS[self.preset_index]


def provider_status(env=None) -> str:
    """Configured provider/model label without secrets, or setup guidance."""
    env = os.environ if env is None else env
    try:
        from .providers import ProviderStore
        profile = ProviderStore().default_profile()
    except Exception:
        profile = None
    if profile is not None:
        model = profile.model or profile.worker_model or "model unset"
        return f"provider={profile.name} model={model}"
    if env.get("LASR_LLM_API_KEY") and env.get("LASR_LLM_MODEL"):
        return f"provider=env model={env['LASR_LLM_MODEL']}"
    return "provider=not configured (run: lasr init)"


def provider_configured(env=None) -> bool:
    return "not configured" not in provider_status(env)


def status_line(cwd=None) -> str:
    return (f"v{__version__}  {provider_status()}  "
            f"cwd={cwd or Path.cwd()}")


def render_home(state: MenuState, width=100) -> list[str]:
    lines = banner(color=False).splitlines()
    lines += ["", status_line(), ""]
    for i, (_key, label, desc) in enumerate(MENU):
        mark = ">" if i == state.index else " "
        lines.append(f" {mark} {label:<18} {desc}")
    lines += ["", "up/down or j/k move   enter select   q quit"]
    return [x[:width] for x in lines]


def render_preset_picker(state: MenuState, target: str, width=100) -> list[str]:
    lines = [f"XSS Scan  target={target}", "", "preset:"]
    desc = {
        "quick": "reflected + DOM, fast first pass",
        "deep": "stored, API, GraphQL, upload, headers lanes",
        "bounty": "deep lanes, conservative rate 2/s, dom-tabs 2",
    }
    for i, preset in enumerate(PRESETS):
        mark = ">" if i == state.preset_index else " "
        lines.append(f" {mark} {preset:<8} {desc[preset]}")
    lines += ["", "up/down choose   enter run   esc back"]
    return [x[:width] for x in lines]


def build_argv(action: str, *, target="", goal="", scope="",
               preset="bounty") -> list[str]:
    """CLI argv handed off after curses exits. Real existing commands only."""
    if action == "hunt":
        argv = ["hunt", "--target", target, "--goal", goal]
        if scope:
            argv += ["--scope", scope]
        return argv
    if action == "xss":
        return ["xss", target, "--preset", preset, "--tui"]
    if action == "eval":
        return ["xss-eval"]
    if action == "dashboard":
        return ["dashboard"]
    if action == "status":
        return ["sessions", "list"]
    return []


def _prompt(stdscr, label: str) -> str:
    import curses
    h, w = stdscr.getmaxyx()
    stdscr.addstr(h - 2, 0, " " * (w - 1))
    stdscr.addstr(h - 2, 0, label[: w - 1])
    curses.echo()
    curses.curs_set(1)
    try:
        raw = stdscr.getstr(h - 2, min(len(label), w - 2), 200)
    except curses.error:
        raw = b""
    curses.noecho()
    curses.curs_set(0)
    return raw.decode("utf-8", "replace").strip()


def _message(stdscr, lines: list[str]) -> None:
    stdscr.erase()
    h, w = stdscr.getmaxyx()
    for i, line in enumerate(lines[: h - 2]):
        try:
            stdscr.addstr(i, 0, line[: w - 1])
        except Exception:
            pass
    stdscr.addstr(h - 1, 0, "press any key to return")
    stdscr.refresh()
    stdscr.getch()


def _choose_preset(stdscr, state: MenuState, target: str) -> str | None:
    import curses
    while True:
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        for i, line in enumerate(render_preset_picker(state, target, w - 1)):
            if i < h - 1:
                stdscr.addstr(i, 0, line)
        stdscr.refresh()
        key = stdscr.getch()
        if key in (curses.KEY_UP, ord("k")):
            state.move_preset(-1)
        elif key in (curses.KEY_DOWN, ord("j")):
            state.move_preset(1)
        elif key in (10, 13, curses.KEY_ENTER):
            return state.preset
        elif key in (27, ord("q")):
            return None


def run_home_tui() -> int:
    """Home screen. Returns process exit code of the handed-off command."""
    if not sys.stdout.isatty():
        print(banner())
        print(status_line())
        print("lasr tui needs an interactive terminal; "
              "try: lasr hunt | lasr xss <url> --preset bounty --tui | "
              "lasr dashboard")
        return 0
    import curses

    state = MenuState()
    chosen: list[str] = []

    def ui(stdscr):
        curses.curs_set(0)
        while True:
            stdscr.erase()
            h, w = stdscr.getmaxyx()
            for i, line in enumerate(render_home(state, w - 1)[: h - 1]):
                try:
                    stdscr.addstr(i, 0, line)
                except curses.error:
                    pass
            stdscr.refresh()
            key = stdscr.getch()
            if key in (curses.KEY_UP, ord("k")):
                state.move(-1)
            elif key in (curses.KEY_DOWN, ord("j")):
                state.move(1)
            elif key in (ord("q"), 27):
                return
            elif key in (10, 13, curses.KEY_ENTER):
                action = state.selected
                if action == "quit":
                    return
                if action == "hunt":
                    if not provider_configured():
                        _message(stdscr, [
                            "Hunt needs a provider profile first.",
                            "",
                            "Run:  lasr init",
                            "or set LASR_LLM_BASE_URL / LASR_LLM_API_KEY / "
                            "LASR_LLM_MODEL.",
                            "",
                            "XSS Scan and XSS Eval work without a provider.",
                        ])
                        continue
                    target = _prompt(stdscr, "target URL: ")
                    if not target:
                        continue
                    goal = _prompt(stdscr, "goal: ")
                    if not goal:
                        continue
                    scope = _prompt(stdscr, "extra scope host (blank ok): ")
                    chosen.extend(build_argv(
                        "hunt", target=target, goal=goal, scope=scope))
                    return
                if action == "xss":
                    target = _prompt(stdscr, "target URL: ")
                    if not target:
                        continue
                    preset = _choose_preset(stdscr, state, target)
                    if preset is None:
                        continue
                    chosen.extend(build_argv(
                        "xss", target=target, preset=preset))
                    return
                chosen.extend(build_argv(action))
                return

    curses.wrapper(ui)
    if not chosen:
        return 0
    print(banner())
    print(f"$ lasr {' '.join(chosen)}")
    return subprocess.call([sys.executable, "-m", "lasr", *chosen])
