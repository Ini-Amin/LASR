"""v0.8.0 lane tests: image-grid captcha lane, solve -> session jar e2e,
and scanner ReDoS regression timings."""
from __future__ import annotations

import io
import json
import sys
import time
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from lasr.captcha import detect_from_html
from lasr.captcha_grid import (
    GridCaptchaError,
    analyze_grid,
    choose_tiles,
    parse_prompt,
    slice_grid,
)
from lasr.harness import HarnessAdapter
from lasr.store import EventStore


def _grid_png(rows: int = 3, cols: int = 3, size: int = 300) -> bytes:
    pil = pytest.importorskip("PIL.Image")
    img = pil.new("RGB", (size, size), "white")
    # paint a distinct band per tile so sha256 differs across tiles
    for r in range(rows):
        for c in range(cols):
            colour = ((r * 53 + c * 29) % 255, (c * 67) % 255, (r * 41) % 255)
            for x in range(c * size // cols, (c + 1) * size // cols):
                for y in range(r * size // rows, (r + 1) * size // rows):
                    img.putpixel((x, y), colour)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


# -- grid lane ---------------------------------------------------------------


def test_parse_prompt_extracts_target_and_grid_size() -> None:
    p = parse_prompt("Select all squares with curtains. If there are none, click skip")
    assert p["asks_select"] is True
    assert p["target"] == "curtains"
    p2 = parse_prompt("Select all images with traffic lights")
    assert p2["target"] == "traffic lights"
    p3 = parse_prompt("Choose all squares that contain buses")
    assert p3["target"] == "buses"
    p4 = parse_prompt("Select all squares with bicycles in a 4x4 grid")
    assert p4["rows"] == 4 and p4["cols"] == 4
    assert parse_prompt("Welcome to the login page")["asks_select"] is False


def test_slice_grid_boxes_centers_and_digests() -> None:
    image = _grid_png()
    grid = slice_grid(image, rows=3, cols=3)
    assert grid["width"] == 300 and grid["height"] == 300
    tiles = grid["tiles"]
    assert len(tiles) == 9
    assert tiles[0]["bbox"] == [0, 0, 100, 100]
    assert tiles[4]["bbox"] == [100, 100, 200, 200]
    assert tiles[8]["center"] == [250.0, 250.0]
    assert len({t["sha256"] for t in tiles}) == 9
    with pytest.raises(GridCaptchaError):
        slice_grid(image, rows=0, cols=3)
    with pytest.raises(GridCaptchaError):
        slice_grid(b"not an image", rows=3, cols=3)


def test_choose_tiles_threshold_and_max() -> None:
    assert choose_tiles([0.1, 0.9, 0.5, 0.49]) == [1, 2]
    assert choose_tiles([0.1, 0.9, 0.8], max_tiles=1) == [1]


def test_analyze_grid_scores_selection_and_clicks(tmp_path: Path) -> None:
    image = _grid_png()
    out = analyze_grid(
        image, prompt="Select all squares with curtains",
        scores=[0.9, 0.1, 0.0, 0.1, 0.8, 0.0, 0.0, 0.1, 0.7],
        threshold=0.5, out_dir=tmp_path / "tiles")
    assert out["target"] == "curtains"
    assert out["method"] == "scores"
    assert out["selection"] == [0, 4, 8]
    clicks = out["clicks"]
    assert [c["index"] for c in clicks] == [0, 4, 8]
    assert clicks[1]["x"] == 150.0 and clicks[1]["y"] == 150.0
    assert 0.49 < clicks[1]["x_frac"] < 0.51
    assert len(list((tmp_path / "tiles").glob("tile-*.png"))) == 9

    manual = analyze_grid(image, rows=3, cols=3, selected=[2, 6])
    assert manual["method"] == "manual"
    assert manual["selection"] == [2, 6]

    with pytest.raises(GridCaptchaError):
        analyze_grid(image, rows=3, cols=3, selected=[99])
    with pytest.raises(GridCaptchaError):
        analyze_grid(image, rows=3, cols=3, scores=[0.5, 0.5])


def test_analyze_grid_with_solver_command(tmp_path: Path) -> None:
    image = _grid_png()
    solver = tmp_path / "solver.py"
    solver.write_text(
        "import json, sys\n"
        "files = sys.argv[1:]\n"
        "scores = [1.0 if i in (1, 3, 4) else 0.0 for i in range(len(files))]\n"
        "print(json.dumps(scores))\n", encoding="utf-8")
    out = analyze_grid(
        image, prompt="select all squares with buses",
        solver_cmd=f"{sys.executable} {solver}", threshold=0.5)
    assert out["method"] == "solver"
    assert out["selection"] == [1, 3, 4]
    assert out["solver"]["returncode"] == 0
    assert "scores" in out and len(out["scores"]) == 9

    # index-score line format also accepted
    solver2 = tmp_path / "solver2.py"
    solver2.write_text(
        "import sys\n"
        "for i in range(len(sys.argv) - 1):\n"
        "    print(f'{i} {0.9 if i == 2 else 0.1}')\n", encoding="utf-8")
    out2 = analyze_grid(image, rows=3, cols=3,
                        solver_cmd=[sys.executable, str(solver2)])
    assert out2["selection"] == [2]


def test_captcha_grid_cli(tmp_path: Path,
                          capsys: pytest.CaptureFixture[str]) -> None:
    from lasr import cli

    img = tmp_path / "challenge.png"
    img.write_bytes(_grid_png())
    old = sys.argv
    sys.argv = ["lasr", "captcha", "grid", "--image", str(img),
                "--prompt", "Select all squares with curtains",
                "--scores", "0.9,0.1,0.0,0.1,0.8,0.0,0.0,0.1,0.7"]
    try:
        cli.main()
    finally:
        sys.argv = old
    out = json.loads(capsys.readouterr().out)
    assert out["lane"] == "grid"
    assert out["target"] == "curtains"
    assert out["selection"] == [0, 4, 8]
    assert len(out["clicks"]) == 3


def test_detect_from_html_reports_grid_prompt() -> None:
    markup = ("<p>Select all squares with curtains</p>"
              "<div class='cf-turnstile' data-sitekey='0x4AAA'></div>")
    det = detect_from_html(markup)
    assert det["grid"]["asks_select"] is True
    assert det["grid"]["target"] == "curtains"
    assert detect_from_html("<p>hello</p>")["grid"] == {}


# -- solve -> session jar e2e -------------------------------------------------


class _SolveBackend:
    """Fake browser: goto lands on a challenge; challenge_click sets a
    cf_clearance cookie exactly once (then the page is 'cleared')."""

    def __init__(self) -> None:
        self._cookies: list[dict[str, Any]] = []
        self._cleared = False
        self.clicks = 0

    def start(self, scope: Any, identify: Any = None, workspace: Any = None) -> None:
        return None

    def new_page(self, worker_key: str = "w", actor: str = "default") -> dict[str, Any]:
        return {"url": "about:blank", "worker": worker_key, "actor": actor}

    def page_alive(self, page: Any) -> bool:
        return True

    def close_page(self, page: Any) -> None:
        return None

    def goto(self, page: Any, url: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        page["url"] = url
        if not self._cleared:
            return {"url": url, "title": "Just a moment", "status": 403}
        return {"url": url, "title": "Welcome", "status": 200}

    def current_url(self, page: Any) -> str:
        return str(page.get("url") or "")

    def title(self, page: Any) -> str:
        return "Just a moment"

    def eval(self, page: Any, js: str) -> Any:
        return ""

    def challenge_click(self, page: Any, *args: Any, **kwargs: Any) -> str:
        self.clicks += 1
        self._cleared = True
        self._cookies = [{
            "name": "cf_clearance", "value": "cleared-token-e2e",
            "domain": "127.0.0.1", "path": "/", "secure": False,
            "httpOnly": True,
        }]
        return 'input[type="checkbox"]'

    def cookies(self, page: Any = None, actor: str | None = None
                ) -> list[dict[str, Any]]:
        return [dict(c) for c in self._cookies]

    def drain_network(self, page: Any = None) -> list[dict[str, Any]]:
        return []

    def drain_page_events(self, page: Any = None) -> list[dict[str, Any]]:
        return []

    def close(self) -> None:
        return None


class _LabServer:
    def __init__(self) -> None:
        gate = {"saw_cookie": False}

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                return None

            def do_GET(self) -> None:
                cookie = str(self.headers.get("Cookie") or "")
                if self.path == "/challenge":
                    body = b"Just a moment"
                    self.send_response(403)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/api/orders":
                    if "cf_clearance=cleared-token-e2e" in cookie:
                        gate["saw_cookie"] = True
                        body = json.dumps({"ok": True, "orders": []}).encode()
                        self.send_response(200)
                    else:
                        body = json.dumps({"challenge": True}).encode()
                        self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "_LabServer":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()


def _body_of(obs: dict[str, Any]) -> dict[str, Any]:
    raw = (obs.get("observation") or {}).get("body")
    if isinstance(raw, str) and raw.strip():
        return json.loads(raw)
    return {}


def test_solve_clearance_flows_into_harness_session_jar(tmp_path: Path) -> None:
    backend = _SolveBackend()
    with _LabServer() as lab:
        store = EventStore(tmp_path / "e2e.db")
        adapter = HarnessAdapter(store, browser_backend_factory=lambda: backend)
        try:
            base = f"http://127.0.0.1:{lab.port}"
            created = adapter.create_run(
                run_id="e2e-run", target=base, scope=[base],
                auto_claim_worker="w1")
            token = created["auto_claimed"]["claim_token"]

            # 1) Before solve: session alice is challenged (negative control).
            pre = adapter.observe_http(
                run_id="e2e-run", intent_id="explore-1", worker_id="w1",
                claim_token=token, url=f"{base}/api/orders",
                session_id="alice", idempotency_key="pre-solve")
            assert pre["http_status"] == 403
            assert _body_of(pre) == {"challenge": True}

            # 2) solve clears the challenge in the browser and syncs clearance
            #    cookies into the harness session named by action_args.session_id.
            solved = adapter.observe_browser(
                run_id="e2e-run", intent_id="explore-1", worker_id="w1",
                claim_token=token, action="solve",
                action_args={"url": f"{base}/challenge",
                             "session_id": "alice", "wait_seconds": 0.2},
                idempotency_key="solve-e2e-1")
            res = solved["result"]
            assert res["cleared"] is True
            assert res["vendor"] == "cloudflare"
            assert res["synced_to_http_jar"] is True
            assert res["synced_session_id"] == "alice"
            assert res["synced_clearance_names"] == ["cf_clearance"]
            # cookie value never leaks into the tool reply
            assert "cleared-token-e2e" not in json.dumps(solved, default=str)

            # 3) observe_http with the same session now passes the challenge.
            post = adapter.observe_http(
                run_id="e2e-run", intent_id="explore-1", worker_id="w1",
                claim_token=token, url=f"{base}/api/orders",
                session_id="alice", idempotency_key="post-solve")
            assert post["http_status"] == 200
            assert _body_of(post) == {"ok": True, "orders": []}

            # 4) another actor's session stays uncleared (per-actor isolation).
            bob = adapter.observe_http(
                run_id="e2e-run", intent_id="explore-1", worker_id="w1",
                claim_token=token, url=f"{base}/api/orders",
                session_id="bob", idempotency_key="bob-check")
            assert bob["http_status"] == 403
        finally:
            adapter.close()
            store.close()


# -- low-severity DoS regression timings ---------------------------------------


def test_scanner_paths_are_linear_on_adversarial_input() -> None:
    """ReDoS regression: each scanner path must finish quickly on hostile input."""
    from lasr import codegraph, imap_client, quarantine, redaction, surface, xss_scan

    budget = 2.0  # seconds; generous on slow CI but catches quadratic blowups

    def timed(fn: Any) -> float:
        start = time.perf_counter()
        fn()
        return time.perf_counter() - start

    heavy_form = "<form " + ("a" * 600 + " ") * 2000 + "<input name=x>" * 50
    t = timed(lambda: surface.parse_html("https://e.test", heavy_form))
    assert t < budget, f"surface.parse_html form scan took {t:.2f}s"

    many_forms = ("<form action=/a method=post>" + "<input name=q value=v>" * 20
                  + "</form>") * 400
    t = timed(lambda: surface.parse_html("https://e.test", many_forms))
    assert t < budget, f"surface.parse_html many forms took {t:.2f}s"

    marker = "m" * 8
    t = timed(lambda: xss_scan.analyze_reflection(marker * 20000, marker))
    assert t < budget, f"analyze_reflection took {t:.2f}s"
    t = timed(lambda: xss_scan.classify_context("<div " * 20000 + "x", 100000))
    assert t < budget, f"classify_context took {t:.2f}s"

    lines = [f"x{i} = {i}" for i in range(300)] * 20
    symbols = tuple(
        codegraph.ParsedSymbol(name=f"s{i}", qualified_name=f"s{i}",
                               kind="function", start_line=1,
                               end_line=len(lines))
        for i in range(2000))
    t = timed(lambda: codegraph._owner_map(lines, symbols, "python"))
    assert t < budget, f"codegraph _owner_map took {t:.2f}s"

    t = timed(lambda: imap_client.extract_otp_codes(
        "subject", ("code: 123456 " * 800)[:16000]))
    assert t < budget, f"extract_otp_codes took {t:.2f}s"
    t = timed(lambda: quarantine.ROLE_RE.search("a\n" * 100000))
    assert t < budget, f"quarantine ROLE_RE took {t:.2f}s"
    t = timed(lambda: redaction.redact_text_for_model(
        ("x://" + "a" * 300 + "@ ") * 5000))
    assert t < budget, f"redact_text_for_model userinfo took {t:.2f}s"
