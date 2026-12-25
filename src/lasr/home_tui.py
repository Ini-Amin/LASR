"""Interactive LASR home TUI (stdlib curses).

The menu enumerates every user-facing LASR subcommand, grouped by section.
XSS is one lane of the product, not the product. Every item hands off to the
real CLI command in the same terminal after curses exits.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from . import __version__
from .identity import banner

# Prompt spec: (field, label, required, default). Empty input uses default;
# empty required input aborts back to the menu. "extra" prompts accept raw
# extra CLI args (shlex split) for commands with many optional flags.
P = tuple  # (field, label, required, default)

DB = ("db", "db path", False, "lasr.db")
RUN = ("run_id", "run id (blank = latest)", False, "")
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


def _db_run(cmd: str) -> tuple:
    return (cmd, "--db", "{db}", "--run-id", "{run_id}", "{extra}")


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
        Item("xss-gui", "XSS Report GUI", "serve an xss-scan report on loopback",
             "xss-gui", (("report", "report JSON path", True, ""), EXTRA),
             ("xss-gui", "--report", "{report}", "{extra}")),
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
    ("Analyze", [
        Item("sessions", "Sessions", "list hunt runs, inspect resumable state",
             "sessions",
             (("sub", "list|show", False, "list"),
              ("run_id", "run id (for show, blank ok)", False, ""), DB),
             ("sessions", "{sub}", "{run_id}", "--db", "{db}")),
        Item("coverage", "Coverage", "asset/exploration graphs, coverage matrix",
             "coverage", (DB, RUN, EXTRA), _db_run("coverage")),
        Item("chains", "Chains", "derived attack-chain graph for a run",
             "chains", (DB, RUN, EXTRA), _db_run("chains")),
        Item("state-graph", "State Graph",
             "bounded state graph from the event ledger", "state-graph",
             (DB, RUN, EXTRA), _db_run("state-graph")),
        Item("delivery", "Delivery", "typed delivery contract and proof summary",
             "delivery", (DB, RUN, EXTRA), _db_run("delivery")),
        Item("usage", "Usage", "USD usage ledger and budget summary", "usage",
             (DB, RUN, EXTRA), _db_run("usage")),
        Item("memory", "Memory", "cross-run target memory from prior runs",
             "memory", (("target", "target URL or host", True, ""), DB, EXTRA),
             ("memory", "show", "{target}", "--db", "{db}", "{extra}")),
        Item("blackboard", "Blackboard",
             "typed facts, hints, reasons, notes for a run", "blackboard",
             (DB, RUN, EXTRA), _db_run("blackboard")),
        Item("trace-search", "Trace Search", "search a hunt run event trace",
             "trace-search",
             (("query", "query (blank ok)", False, ""), DB, RUN, EXTRA),
             ("trace-search", "--query", "{query}", "--db", "{db}",
              "--run-id", "{run_id}", "{extra}")),
        Item("replay", "Replay", "replay a saved context selection record",
             "replay", (("record", "replay JSON record path", True, ""),),
             ("replay", "{record}")),
        Item("diff-identity", "Diff Identity",
             "content-addressed identity for a working-tree diff",
             "diff-identity",
             (("repo", "git repo path", False, "."), EXTRA),
             ("diff-identity", "--repo", "{repo}", "{extra}")),
    ]),
    ("Knowledge", [
        Item("skills", "Skills", "skill playbooks and specialist roles", "skills",
             (("sub", "list|show", False, "list"),
              ("name", "skill/specialist name (for show, blank ok)", False, ""),
              EXTRA),
             ("skills", "{sub}", "{name}", "{extra}")),
        Item("packs", "Packs", "bundled offline skill/knowledge packs", "packs",
             (("sub", "list|show|search|read|verify", False, "list"),
              ("arg", "pack / query / item id (blank ok)", False, ""), EXTRA),
             ("packs", "{sub}", "{arg}", "{extra}")),
        Item("vulnintel", "VulnIntel",
             "offline KEV/EPSS/GHSA enrichment", "vulnintel",
             (("ghsa", "GHSA advisories JSON file", True, ""), EXTRA),
             ("vulnintel", "enrich", "--ghsa", "{ghsa}", "{extra}")),
        Item("scope", "Scope", "inspect or approve discovered hosts", "scope",
             (("sub", "list|approve", False, "list"),
              ("host", "host (for approve, blank ok)", False, ""),
              ("reason", "approval reason (blank ok)", False, ""), DB),
             ("scope", "{sub}", "{host}", "--reason", "{reason}",
              "--db", "{db}")),
    ]),
    ("Labs & Benchmarks", [
        Item("lab", "Lab", "loopback local lab target for first hunts", "lab",
             (("port", "port", False, "8765"),), ("lab", "--port", "{port}")),
        Item("safety-lab", "Safety Lab", "loopback safety lab, harmless fixtures",
             "safety-lab", (("port", "port", False, "8766"),),
             ("safety-lab", "--port", "{port}")),
        Item("safety-demo", "Safety Demo", "offline scripted hunt, safety lab",
             "safety-demo", (EXTRA,), ("safety-demo", "{extra}")),
        Item("quickstart", "Quickstart", "beginner path, optional demo",
             "quickstart", (EXTRA,), ("quickstart", "{extra}")),
        Item("demo", "Demo", "offline architecture demonstration", "demo",
             (EXTRA,), ("demo", "{extra}")),
        Item("benchmark", "Benchmark", "offline context retrieval benchmark",
             "benchmark", (EXTRA,), ("benchmark", "{extra}")),
        Item("hunt-benchmark", "Hunt Benchmark",
             "local-lab hunt benchmark, deterministic baseline",
             "hunt-benchmark", (EXTRA,), ("hunt-benchmark", "{extra}")),
        Item("lab-eval", "Lab Eval",
             "payload checks vs DVWA/Juice Shop/PortSwigger lab", "lab-eval",
             (("lab", "dvwa|juice_shop|portswigger_academy", False,
               "juice_shop"), EXTRA),
             ("lab-eval", "--lab", "{lab}", "{extra}")),
        Item("waf-bench", "WAF Bench", "deterministic local WAF benchmark",
             "waf-bench", (EXTRA,), ("waf-bench", "{extra}")),
        Item("waf-live", "WAF Live", "probe one live URL for WAF signals",
             "waf-live", (("url", "URL", True, ""), EXTRA),
             ("waf-live", "--url", "{url}", "{extra}")),
        Item("evaluate", "Evaluate",
             "knowledge utilization and calibration reports", "evaluate",
             (DB, RUN, EXTRA), _db_run("evaluate")),
        Item("eval", "XSS Eval", "ground-truth XSS eval, precision/recall/F1",
             "xss-eval",
             (("baseline", "baseline JSON (blank ok)", False, ""), EXTRA),
             ("xss-eval", "--baseline", "{baseline}", "{extra}")),
        Item("sec-ace", "Sec-ACE", "offline Sec-ACE adapter surface and reports",
             "sec-ace",
             (("sub", "surface|report", False, "surface"), EXTRA),
             ("sec-ace", "{sub}", "{extra}")),
        Item("benchmark-records", "Benchmark Records",
             "verify or list local benchmark record files", "benchmark-records",
             (("sub", "list|verify", False, "list"),
              ("path", "record file path", True, "")),
             ("benchmark-records", "{sub}", "{path}")),
        Item("defensive-pack", "Defensive Pack",
             "candidate rules from confirmed findings, 0-FP validated",
             "defensive-pack", (DB, RUN, EXTRA), _db_run("defensive-pack")),
        Item("opplan", "OpPlan", "validate an OPPLAN DAG, readiness/status",
             "opplan", (("file", "OPPLAN JSON file", True, ""), EXTRA),
             ("opplan", "--file", "{file}", "{extra}")),
    ]),
    ("Setup", [
        Item("init", "Init", "interactive provider setup wizard", "init",
             (EXTRA,), ("init", "{extra}")),
        Item("provider", "Provider", "reusable provider profiles", "provider",
             (("sub", "add|list|show|test|use|remove", False, "list"),
              ("name", "profile name (blank ok)", False, ""), EXTRA),
             ("provider", "{sub}", "{name}", "{extra}")),
        Item("vault", "Vault",
             "headers, tool credentials, IMAP, program profiles", "vault",
             (("sub", "status|header|cred|mailbox|program", False, "status"),
              EXTRA),
             ("vault", "{sub}", "{extra}")),
        Item("imap", "IMAP", "read-only IMAP: test, OTP lookup, triager status",
             "imap",
             (("sub", "test|alias|verify|triager", False, "test"), EXTRA),
             ("imap", "{sub}", "{extra}")),
        Item("cleanup", "Cleanup", "clean spill temp files in a workspace",
             "cleanup", (("workspace", "workspace path", False, "."), EXTRA),
             ("cleanup", "{workspace}", "{extra}")),
        Item("migrations", "Migrations", "inspect SQLite schema migrations",
             "migrations", (DB, EXTRA),
             ("migrations", "status", "--db", "{db}", "{extra}")),
    ]),
    ("", [
        Item("quit", "Quit", "exit LASR", ""),
    ]),
]

ITEMS: list[Item] = [it for _s, items in SECTIONS for it in items]
MENU = [(it.key, it.label, it.desc) for it in ITEMS]
PRESETS = ["quick", "deep", "bounty"]


@dataclass
class MenuState:
    index: int = 0  # index into visible items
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
    def selected(self) -> str:
        vis = self.visible()
        return vis[self.index].key if vis else "quit"

    @property
    def selected_item(self) -> Item | None:
        vis = self.visible()
        return vis[self.index] if vis else None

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


def _menu_lines(state: MenuState) -> tuple[list[str], int]:
    """Full menu lines plus line number of the selected item."""
    vis = {it.key for it in state.visible()}
    selected_key = state.selected
    lines: list[str] = []
    selected_line = 0
    for section, items in SECTIONS:
        shown = [it for it in items if it.key in vis]
        if not shown:
            continue
        if section:
            lines.append(f"[{section}]")
        for it in shown:
            mark = ">" if it.key == selected_key else " "
            if it.key == selected_key:
                selected_line = len(lines)
            lines.append(f" {mark} {it.label:<20} {it.desc}")
    if not lines:
        lines = ["  (no match, esc clears filter)"]
    return lines, selected_line


def render_home(state: MenuState, width=100, height: int | None = None) -> list[str]:
    head = banner(color=False).splitlines()
    head += ["", status_line()]
    if state.filter:
        head.append(f"filter: {state.filter}")
    head.append("")
    menu, selected_line = _menu_lines(state)
    foot = ["", "up/down or j/k move   PgUp/PgDn page   g/G top/bottom   "
            "/ filter   enter select   q quit"]
    if height is not None:
        room = max(3, height - len(head) - len(foot))
        if len(menu) > room:
            start = max(0, min(selected_line - room // 2, len(menu) - room))
            menu = menu[start:start + room]
    return [x[:width] for x in head + menu + foot]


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


def validate(item: Item, values: dict) -> str:
    """Conditional required fields per subcommand; '' means ok."""
    sub = values.get("sub", "")
    if item.key == "sessions" and sub == "show" and not values.get("run_id"):
        return "run id is required for sessions show"
    if item.key == "skills" and sub == "show" and not values.get("name"):
        return "name is required for skills show"
    if item.key == "packs" and sub in ("show", "search", "read") \
            and not values.get("arg"):
        return f"argument is required for packs {sub}"
    if item.key == "scope" and sub == "approve" and not (
            values.get("host") and values.get("reason")):
        return "host and reason are required for scope approve"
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
            elif key == curses.KEY_PPAGE:
                state.page(-1, max(3, h - 16))
            elif key == curses.KEY_NPAGE:
                state.page(1, max(3, h - 16))
            elif key == ord("g"):
                state.jump(0)
            elif key == ord("G"):
                state.jump(len(state.visible()) - 1)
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
                        "Other lanes work without a provider.",
                    ])
                    continue
                argv = _collect(stdscr, state, item)
                if argv is None:
                    continue
                chosen.extend(argv)
                return

    curses.wrapper(ui)
    if not chosen:
        return 0
    print(banner())
    print(f"$ lasr {' '.join(chosen)}")
    return subprocess.call([sys.executable, "-m", "lasr", *chosen])
