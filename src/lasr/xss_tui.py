"""Stdlib curses TUI for lasr xss-scan. No new dependencies."""

from __future__ import annotations
import sys
import threading
from collections import deque
from typing import Any, Callable

from .identity import compact_header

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
        self.selected = 0
        self.paused = False
        self._resume = threading.Event()
        self._resume.set()

    def toggle_pause(self) -> bool:
        self.paused = not self.paused
        if self.paused:
            self._resume.clear()
        else:
            self._resume.set()
        return self.paused

    def wait_if_paused(self, timeout=0.2) -> None:
        # Cooperative gate: scanner thread blocks here between progress
        # events while paused. Done state never blocks.
        while self.paused and not self.done:
            self._resume.wait(timeout)

    def move_selection(self, delta: int) -> None:
        if self.findings:
            self.selected = max(
                0, min(len(self.findings) - 1, self.selected + delta))

    def finding_detail_lines(self, width=100) -> list[str]:
        if not self.findings:
            return ["no findings yet", "", "esc/f close"]
        f = self.findings[min(self.selected, len(self.findings) - 1)]
        signals = f.get("signals") or {}
        sig = ", ".join(f"{k}={v}" for k, v in signals.items()) or "n/a"
        lines = [
            f"finding {self.selected + 1}/{len(self.findings)}",
            "",
            f"status:    {f.get('status', '')}",
            f"type:      {f.get('type', '')}",
            f"parameter: {f.get('parameter', '')}",
            f"url:       {f.get('url', '')}",
            f"payload:   {f.get('payload_name') or f.get('payload', '')}",
            f"context:   {f.get('context', '')}",
            f"signals:   {sig}",
            f"nonce:     {f.get('nonce', '')}",
            f"screenshot:{f.get('screenshot', '')}",
            "",
            "up/down select   esc/f close",
        ]
        return [x[:width] for x in lines]

    def help_lines(self, width=100) -> list[str]:
        lines = [
            "LASR XSS lane keys",
            "",
            "p        pause / resume scan (cooperative, between events)",
            "up/down  select finding (j/k works too)",
            "f/enter  finding detail overlay",
            "?        this help",
            "q        close view (scan thread is daemon; "
            "wait for done for report)",
            "",
            "esc/? close",
        ]
        return [x[:width] for x in lines]

    def apply(self, event: dict[str, Any]) -> None:
        if event.get("kind") != "done":
            self.wait_if_paused()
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
            compact_header("XSS lane"),
            f"target={self.target}  preset={self.preset}  "
            f"scope={self.scope}  rate={self.rate}/s"
            + ("  PAUSED" if self.paused else ""),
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
        start = max(0, len(self.findings) - 6)
        for i, f in enumerate(self.findings[start:], start=start):
            mark = ">" if i == self.selected else " "
            lines.append(
                f" {mark}{f.get('status')} {f.get('type', '')} "
                f"{f.get('parameter', '')} {f.get('url', '')}"
            )
        lines += ["", "log:"] + [f"  {x}" for x in list(self.log)[-6:]]
        lines.append("p pause  up/down select  f detail  ? help  q quit")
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
        overlay = None  # None | "detail" | "help"
        while True:
            stdscr.erase()
            h, w = stdscr.getmaxyx()
            if overlay == "detail":
                view = state.finding_detail_lines(max(20, w - 1))
            elif overlay == "help":
                view = state.help_lines(max(20, w - 1))
            else:
                view = state.render_lines(max(20, w - 1))
            for i, line in enumerate(view[: h - 1]):
                try:
                    stdscr.addstr(i, 0, line)
                except curses.error:
                    pass
            stdscr.refresh()
            try:
                key = stdscr.getch()
            except curses.error:
                key = -1
            if overlay is not None:
                if key in (27, ord("f"), ord("?"), ord("q")):
                    overlay = None
                elif key in (curses.KEY_UP, ord("k")):
                    state.move_selection(-1)
                elif key in (curses.KEY_DOWN, ord("j")):
                    state.move_selection(1)
                curses.napms(60)
                continue
            if key in (ord("q"), 27):
                break
            elif key == ord("p"):
                state.toggle_pause()
            elif key in (curses.KEY_UP, ord("k")):
                state.move_selection(-1)
            elif key in (curses.KEY_DOWN, ord("j")):
                state.move_selection(1)
            elif key in (ord("f"), 10, 13, curses.KEY_ENTER):
                overlay = "detail"
            elif key == ord("?"):
                overlay = "help"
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
