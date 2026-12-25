"""Stdlib curses TUI for lasr xss-scan. No new dependencies."""

from __future__ import annotations
import sys
import threading
from collections import deque
from typing import Any, Callable

LANES = [
    "crawl",
    "reflected",
    "dom",
    "postmessage",
    "stored",
    "api",
    "graphql",
    "upload",
    "headers",
    "blind",
]


class TuiState:
    def __init__(self, target="", preset="", scope="", rate=0.0):
        self.target = target
        self.preset = preset or "custom"
        self.scope = scope
        self.rate = rate
        self.lanes = {lane: "pending" for lane in LANES}
        self.counters = {
            "pages": 0,
            "points": 0,
            "requests": 0,
            "confirms": 0,
            "confirmed": 0,
            "suspect": 0,
            "reflected": 0,
        }
        self.findings = []
        self.log = deque(maxlen=12)
        self.done = False

    def apply(self, event: dict[str, Any]) -> None:
        kind = event.get("kind", "")
        if kind == "lane":
            lane = event.get("lane", "")
            if lane in self.lanes:
                self.lanes[lane] = event.get("state", "running")
            self.log.append(f"{lane}: {event.get('state', '')}")
        elif kind == "stats":
            for k, v in (event.get("stats") or {}).items():
                if k in self.counters and isinstance(v, (int, float)):
                    self.counters[k] = v
        elif kind == "finding":
            f = event.get("finding") or {}
            self.findings.append(f)
            self.log.append(
                f"{f.get('status', '?')} {f.get('type', '')} "
                f"{f.get('parameter', '')} {f.get('url', '')}"
            )
        elif kind == "log":
            self.log.append(str(event.get("message", "")))
        elif kind == "done":
            self.done = True
            for lane, state in self.lanes.items():
                if state == "running":
                    self.lanes[lane] = "done"

    def render_lines(self, width=100):
        c = self.counters
        lines = [
            f"LASR XSS  target={self.target}  preset={self.preset}  "
            f"scope={self.scope}  rate={self.rate}/s",
            f"pages={c['pages']} points={c['points']} "
            f"requests={c['requests']} confirms={c['confirms']}  "
            f"CONFIRMED={c['confirmed']} suspect={c['suspect']} "
            f"reflected={c['reflected']}",
            "",
        ]
        marks = {"pending": "[ ]", "running": "[>]", "done": "[x]", "skipped": "[-]"}
        for lane in LANES:
            lines.append(f" {marks.get(self.lanes[lane], '[ ]')} {lane}")
        lines += ["", "findings:"]
        for f in self.findings[-6:]:
            lines.append(
                f"  {f.get('status')} {f.get('type', '')} "
                f"{f.get('parameter', '')} {f.get('url', '')}"
            )
        lines += ["", "log:"] + [f"  {x}" for x in list(self.log)[-6:]]
        lines.append("q quit")
        return [x[:width] for x in lines]


def run_tui(state: TuiState, worker: Callable[[], Any]) -> Any:
    """Run worker in thread, curses UI in main. Plain fallback non-tty."""
    if not sys.stdout.isatty():
        print("tui: not a tty, plain output")
        return worker()
    import curses

    result = {}

    def run():
        try:
            result["value"] = worker()
        except BaseException as exc:
            result["error"] = exc
        state.apply({"kind": "done"})

    thread = threading.Thread(target=run, daemon=True)
    thread.start()

    def ui(stdscr):
        curses.curs_set(0)
        stdscr.nodelay(True)
        while True:
            stdscr.erase()
            h, w = stdscr.getmaxyx()
            for i, line in enumerate(state.render_lines(max(20, w - 1))[: h - 1]):
                try:
                    stdscr.addstr(i, 0, line)
                except curses.error:
                    pass
            stdscr.refresh()
            try:
                key = stdscr.getch()
            except curses.error:
                key = -1
            if key in (ord("q"), 27):
                break
            if state.done and not thread.is_alive():
                stdscr.nodelay(False)
                stdscr.getch()
                break
            curses.napms(120)

    curses.wrapper(ui)
    thread.join(timeout=2)
    if "error" in result:
        raise result["error"]
    return result.get("value")
