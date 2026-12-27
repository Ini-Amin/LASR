"""Interactive LASR home TUI (stdlib curses).

Curated core menu only: Hunt, XSS lane, dashboard, steering, status.
Other CLI subcommands stay available from the shell, not this menu.
Every item hands off to the real CLI command in the same terminal
after curses exits.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from . import __version__
from .output import terminal_safe
from .identity import banner, compact_header

# Prompt spec: (field, label, required, default). Empty input uses default;
# empty required input aborts back to the menu. "extra" prompts accept raw
# extra CLI args (shlex split) for commands with many optional flags.
P = tuple  # (field, label, required, default)

DB = ("db", "db path", False, "lasr.db")
EXTRA = ("extra", "extra args (blank ok)", False, "")


@dataclass(frozen=True)
class Item:
    key: str
    label: str
    desc: str
    command: str  # real CLI subcommand ("" for quit)
    prompts: tuple = ()
    # argv template tokens; {field} substituted, token dropped if field empty,
    # a preceding --flag token is dropped together with its empty value.
    argv: tuple = ()




SECTIONS: list[tuple[str, list[Item]]] = [
    ("Operate", [
        Item("hunt", "Hunt", "autonomous planner/worker hunt on an in-scope target",
             "hunt",
             (("target", "target URL", True, ""), ("goal", "goal", True, ""),
              ("scope", "extra scope host (blank ok)", False, "")),
             ("hunt", "--target", "{target}", "--goal", "{goal}",
              "--scope", "{scope}")),
        Item("xss", "XSS Scan", "deterministic XSS lane with canary confirmation",
             "xss", (("target", "target URL", True, ""),),
             ("xss", "{target}", "--preset", "{preset}", "--tui")),
        Item("dashboard", "Dashboard",
             "live ledger, approvals, steering (loopback)", "dashboard",
             (DB, EXTRA), ("dashboard", "--db", "{db}", "{extra}")),
        Item("steer", "Steer / Approvals",
             "queue steering or answer approvals for a hunt", "steer",
             (("sub", "message|pause|resume|stop|approve|deny|pending",
               False, "pending"),
              ("text", "message text / request id (blank ok)", False, ""),
              DB, EXTRA),
             ("steer", "{sub}", "{text}", "--db", "{db}", "{extra}")),
        Item("status", "Status", "print live hunt status JSON", "status",
             (("path", "status file path (blank = default)", False, ""),),
             ("status", "{path}")),
    ]),
    ("", [
        Item("quit", "Quit", "exit LASR", ""),
    ]),
]

ITEMS: list[Item] = [it for _s, items in SECTIONS for it in items]
MENU = [(it.key, it.label, it.desc) for it in ITEMS]
PRESETS = ["quick", "deep", "bounty"]
PRIMARY_KEYS = ("hunt", "xss", "dashboard", "steer", "status")


@dataclass
class MenuState:
    index: int = 0  # index into visible()
    preset_index: int = 2  # bounty default
    filter: str = ""

    def visible(self) -> list[Item]:
        if not self.filter:
            return list(ITEMS)
        f = self.filter.lower()
        return [it for it in ITEMS
                if f in it.label.lower() or f in it.command.lower()
                or f in it.desc.lower()]

    def move(self, delta: int) -> None:
        n = len(self.visible())
        if n:
            self.index = (self.index + delta) % n

    def jump(self, pos: int) -> None:
        n = len(self.visible())
        if n:
            self.index = max(0, min(pos, n - 1))

    def page(self, delta: int, page_size: int = 10) -> None:
        self.jump(self.index + delta * page_size)

    def set_filter(self, text: str) -> None:
        self.filter = text
        self.index = 0

    def move_preset(self, delta: int) -> None:
        self.preset_index = (self.preset_index + delta) % len(PRESETS)

    @property
    def selected_item(self) -> Item | None:
        vis = self.visible()
        return vis[self.index] if vis else None

    @property
    def selected(self) -> str:
        item = self.selected_item
        return item.key if item else "quit"

    def hotkey(self, digit: int) -> bool:
        """1-5 jump to the core Operate items."""
        if not 1 <= digit <= len(PRIMARY_KEYS):
            return False
        self.filter = ""
        for i, it in enumerate(self.visible()):
            if it.key == PRIMARY_KEYS[digit - 1]:
                self.index = i
                return True
        return False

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
    return terminal_safe(f"v{__version__}  {provider_status()}  "
                         f"cwd={cwd or Path.cwd()}")


def render_home(state: MenuState, width=100,
                height: int | None = None) -> list[str]:
    head = [compact_header(), "hunt | xss | dashboard", status_line()]
    if state.filter:
        head.append(f"filter: {state.filter}")
    head += ["", "[Operate]"]
    hot = {k: str(i + 1) for i, k in enumerate(PRIMARY_KEYS)}
    menu: list[str] = []
    vis = state.visible()
    if not vis:
        menu.append("  (no match, esc clears filter)")
    for i, it in enumerate(vis):
        mark = ">" if i == state.index else " "
        num = hot.get(it.key, " ")
        menu.append(f" {mark} {num} {it.label:<18} {it.desc}")
    foot = ["", "1-5 jump   up/down or j/k   / filter   enter select   q quit"]
    lines = head + menu + foot
    if height is not None:
        lines = lines[:height]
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


def build_argv(action: str, *, target="", goal="", scope="", preset="bounty",
               values: dict | None = None) -> list[str]:
    """CLI argv handed off after curses exits. Real existing commands only."""
    vals = dict(values or {})
    vals.setdefault("target", target)
    vals.setdefault("goal", goal)
    vals.setdefault("scope", scope)
    vals.setdefault("preset", preset)
    item = next((it for it in ITEMS if it.key == action), None)
    if item is None or not item.command:
        return []
    # defaults from prompt specs
    for fname, _label, _req, default in item.prompts:
        vals.setdefault(fname, default)
    argv: list[str] = []
    tokens = list(item.argv)
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok.startswith("{") and tok.endswith("}"):
            fname = tok[1:-1]
            value = str(vals.get(fname, "") or "")
            if fname == "extra":
                if value:
                    argv.extend(shlex.split(value))
            elif value:
                argv.append(value)
            elif argv and argv[-1].startswith("--"):
                argv.pop()  # drop flag whose value is empty
            i += 1
        else:
            argv.append(tok)
            i += 1
    return argv


def _safe_curs_set(visibility: int) -> None:
    import curses
    try:
        curses.curs_set(visibility)
    except curses.error:
        pass


def _prompt(stdscr, label: str) -> str:
    import curses
    h, w = stdscr.getmaxyx()
    stdscr.addstr(h - 2, 0, " " * (w - 1))
    stdscr.addstr(h - 2, 0, label[: w - 1])
    curses.echo()
    _safe_curs_set(1)
    try:
        raw = stdscr.getstr(h - 2, min(len(label), w - 2), 200)
    except curses.error:
        raw = b""
    curses.noecho()
    _safe_curs_set(0)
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


def validate(item: Item, values: dict) -> str:
    """Conditional required fields; '' means ok."""
    sub = values.get("sub", "")
    if item.key == "steer" and sub in ("message", "approve", "deny") \
            and not values.get("text"):
        return f"text/request id is required for steer {sub}"
    return ""


def _collect(stdscr, state: MenuState, item: Item) -> list[str] | None:
    """Prompt for item fields; None means back to menu."""
    values: dict[str, str] = {}
    for fname, label, required, default in item.prompts:
        hint = f" [{default}]" if default else ""
        value = _prompt(stdscr, f"{item.label} {label}{hint}: ")
        if not value:
            value = default
        if required and not value:
            _message(stdscr, [f"{item.label}: {label} is required.",
                              "Back to menu."])
            return None
        values[fname] = value
    problem = validate(item, values)
    if problem:
        _message(stdscr, [f"{item.label}: {problem}.", "Back to menu."])
        return None
    if item.key == "xss":
        preset = _choose_preset(stdscr, state, values.get("target", ""))
        if preset is None:
            return None
        values["preset"] = preset
    return build_argv(item.key, values=values)


def _print_non_interactive_home() -> None:
    print(banner())
    print(status_line())
    print("")
    print("Quick commands:")
    print("  lasr doctor                       check environment, providers & packs")
    print("  lasr init                         configure an LLM provider profile")
    print("  lasr hunt --target URL --goal G   start an evidence-verified hunt")
    print("  lasr xss <url> --preset bounty    run deterministic XSS verification")
    print("  lasr dashboard --db lasr.db       open live ledger & approval UI")
    print("  lasr --help                       show all grouped commands")


def run_home_tui() -> int:
    """Home screen. Returns process exit code of the handed-off command."""
    term = os.environ.get("TERM", "")
    if (not sys.stdout.isatty() or not sys.stdin.isatty()
            or term in ("", "dumb")):
        _print_non_interactive_home()
        return 0
    import curses

    state = MenuState()
    chosen: list[str] = []

    def ui(stdscr):
        _safe_curs_set(0)
        filtering = False
        while True:
            stdscr.erase()
            h, w = stdscr.getmaxyx()
            for i, line in enumerate(render_home(state, w - 1, h - 1)):
                try:
                    stdscr.addstr(i, 0, line)
                except curses.error:
                    pass
            stdscr.refresh()
            key = stdscr.getch()
            if filtering:
                if key in (10, 13, curses.KEY_ENTER):
                    filtering = False
                elif key == 27:
                    state.set_filter("")
                    filtering = False
                elif key in (curses.KEY_BACKSPACE, 127, 8):
                    state.set_filter(state.filter[:-1])
                elif 32 <= key < 127:
                    state.set_filter(state.filter + chr(key))
                continue
            if key in (curses.KEY_UP, ord("k")):
                state.move(-1)
            elif key in (curses.KEY_DOWN, ord("j")):
                state.move(1)
            elif key == ord("g"):
                state.jump(0)
            elif key == ord("G"):
                state.jump(len(state.visible()) - 1)
            elif ord("1") <= key <= ord("6"):
                state.hotkey(key - ord("0"))
            elif key == ord("/"):
                filtering = True
            elif key == 27 and state.filter:
                state.set_filter("")
            elif key in (ord("q"), 27):
                return
            elif key in (10, 13, curses.KEY_ENTER):
                item = state.selected_item
                if item is None or item.key == "quit":
                    return
                if item.key == "hunt" and not provider_configured():
                    _message(stdscr, [
                        "Hunt needs a provider profile first.",
                        "",
                        "Run:  lasr init",
                        "or set LASR_LLM_BASE_URL / LASR_LLM_API_KEY / "
                        "LASR_LLM_MODEL.",
                        "",
                        "XSS Scan works without a provider.",
                    ])
                    continue
                argv = _collect(stdscr, state, item)
                if argv is None:
                    continue
                chosen.extend(argv)
                return

    try:
        curses.wrapper(ui)
    except curses.error:
        _print_non_interactive_home()
        return 0
    if not chosen:
        return 0
    print(banner())
    print(f"$ lasr {' '.join(chosen)}")
    return subprocess.call([sys.executable, "-m", "lasr", *chosen])
