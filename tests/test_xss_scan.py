"""Tests for the deterministic XSS scanner lane (lasr xss-scan)."""
from __future__ import annotations

import html
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from lasr.browser import valid_xss_nonce, xss_canary_js
from lasr.xss_scan import (
    InjectionPoint,
    bypass_payloads,
    parse_retry_after,
    profile_filter,
    XssScanConfig,
    XssScanner,
    analyze_reflection,
    classify_context,
    normalize_url,
    payloads_for_context,
    render_markdown,
    write_reports,
)

MARKER = "lasrxssdeadbeef"


@pytest.mark.parametrize("body,expected", [
    (f"<p>{MARKER}</p>", "html"),
    (f'<input value="{MARKER}">', "attr-dq"),
    (f"<input value='{MARKER}'>", "attr-sq"),
    (f"<input value={MARKER}>", "attr-unquoted"),
    (f"<script>var x = '{MARKER}';</script>", "script"),
    (f"<style>.a {{ content: '{MARKER}'; }}</style>", "style"),
    (f"<textarea>{MARKER}</textarea>", "textarea"),
    (f"<title>{MARKER}</title>", "title"),
    (f"<!-- {MARKER} -->", "comment"),
    (f'<a href="/x?a=1" title="{MARKER}">y</a>', "attr-dq"),
    (f"<div>{MARKER}<script>1</script></div>", "html"),
])
def test_classify_context(body, expected):
    assert classify_context(body, body.index(MARKER)) == expected


def test_analyze_reflection_chars_raw_and_encoded():
    raw = f"<p>{MARKER}\"'<>`{MARKER}</p>"
    result = analyze_reflection(raw, MARKER)
    assert result["reflected"] and result["contexts"] == ["html"]
    assert set(result["chars"].values()) == {"raw"}

    escaped = f"<p>{MARKER}&quot;&#39;&lt;&gt;&#96;{MARKER}</p>"
    result = analyze_reflection(escaped, MARKER)
    assert set(result["chars"].values()) == {"encoded"}

    stripped = f"<p>{MARKER}{MARKER}</p>"
    result = analyze_reflection(stripped, MARKER)
    assert set(result["chars"].values()) == {"stripped"}

    assert analyze_reflection("<p>nothing</p>", MARKER)["reflected"] is False


def test_analyze_reflection_multiple_contexts():
    body = f'<input value="{MARKER}"><p>{MARKER}</p>'
    result = analyze_reflection(body, MARKER)
    assert result["contexts"] == ["attr-dq", "html"]
    assert result["occurrences"] == 2


def test_payload_ladder_embeds_canary_nonce():
    nonce = "lasr0123456789ab"
    assert valid_xss_nonce(nonce)
    for context in ("html", "attr-dq", "attr-sq", "attr-unquoted",
                    "script", "style", "textarea", "title", "comment",
                    "unknown"):
        entries = payloads_for_context(context, nonce)
        assert entries, context
        for entry in entries:
            assert xss_canary_js(nonce) in entry["payload"]
            assert nonce in entry["payload"]
            # Canary JS is single-quote-only; no template may add a
            # double quote inside the JS itself.
            assert '"' not in xss_canary_js(nonce)


def test_injection_point_build_url():
    point = InjectionPoint(url="http://h.test/search?q=old&page=2",
                           param="q", location="query",
                           base_params=[("q", "old"), ("page", "2")])
    built = point.build_url("<svg>")
    assert "page=2" in built and "q=%3Csvg%3E" in built
    assert point.template == "http://h.test/search"

    path_point = InjectionPoint(url="http://h.test/item/5",
                                param="(path)", location="path")
    assert path_point.build_url("<svg>") == \
        "http://h.test/item/5/%3Csvg%3E"


def test_normalize_url_dedup_and_static_skip():
    assert normalize_url("HTTP://H.Test:80/a?b=2&a=1#frag") == \
        "http://h.test/a?a=1&b=2"
    assert normalize_url("http://h.test/style.css") is None
    assert normalize_url("javascript:alert(1)") is None
    assert normalize_url("http://user@h.test/") is None


# --------------------------------------------------------------------------
# Local multi-page lab
# --------------------------------------------------------------------------

class _LabHandler(BaseHTTPRequestHandler):
    seen_hosts: list[str] = []
    identify_headers: list[str] = []

    def do_GET(self):  # noqa: N802
        parts = urlsplit(self.path)
        path, query = parts.path, parse_qs(parts.query)
        type(self).seen_hosts.append(self.headers.get("Host", ""))
        type(self).identify_headers.append(
            self.headers.get("X-Bug-Bounty", ""))
        if path == "/":
            body = (
                "<html><body>"
                '<a href="/search?q=test">search</a>'
                '<a href="/safe?q=test">safe</a>'
                '<a href="/attr?name=test">attr</a>'
                '<a href="/form">form</a>'
                '<a href="/style.css">css</a>'
                '<a href="http://example.com/evil?q=test">external</a>'
                "</body></html>")
        elif path == "/search":
            body = f"<html><body><p>{query.get('q', [''])[0]}</p></body></html>"
        elif path == "/safe":
            body = ("<html><body><p>"
                    f"{html.escape(query.get('q', [''])[0])}"
                    "</p></body></html>")
        elif path == "/attr":
            body = (f'<html><body><input value="{query.get("name", [""])[0]}">'
                    "</body></html>")
        elif path == "/form":
            body = ('<html><body><form action="/search2" method="get">'
                    '<input name="query" value="hi">'
                    '<input name="page" value="1">'
                    "</form></body></html>")
        elif path == "/search2":
            body = ("<html><body><p>"
                    f"{query.get('query', [''])[0]}"
                    "</p></body></html>")
        elif path == "/hidden":
            body = ("<html><body><p>"
                    f"{query.get('debug', [''])[0]}"
                    "</p></body></html>")
        elif path.startswith("/path/"):
            body = f"<html><body><p>{unquote(path[6:])}</p></body></html>"
        elif path == "/redir-out":
            self.send_response(302)
            self.send_header("Location", "http://example.com/evil")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        else:
            body = "<html><body>not found</body></html>"
            self.send_response(404)
            encoded = body.encode()
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return
        encoded = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, *args):
        pass


@pytest.fixture()
def lab():
    _LabHandler.seen_hosts = []
    _LabHandler.identify_headers = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def fake_confirmer(url: str, nonce: str) -> dict:
    """Simulate browser execution: fetch and check raw payload reflection."""
    with urllib.request.urlopen(url, timeout=5) as response:
        body = response.read().decode("utf-8", "replace")
    executed = nonce in body and "<svg" in body
    return {"executed": executed,
            "signals": {"dialog": executed, "console": executed,
                        "canary_window": executed},
            "screenshot": "/tmp/fake-shot.png" if executed else None}


def _config(lab: str, tmp_path: Path, **overrides) -> XssScanConfig:
    values = dict(seeds=[lab + "/"], rate=0, max_requests=500,
                  out_dir=tmp_path)
    values.update(overrides)
    return XssScanConfig(**values)


def test_full_scan_confirmed_vs_reflected(lab, tmp_path):
    report = XssScanner(_config(lab, tmp_path),
                        confirmer=fake_confirmer).run()
    stats = report["stats"]
    assert stats["pages_crawled"] >= 5
    assert stats["requests"] <= 500
    assert stats["skipped_out_of_scope"] >= 1

    confirmed = {(f["url"].rsplit("/", 1)[-1], f["parameter"])
                 for f in report["confirmed"]}
    assert ("search", "q") in confirmed
    assert ("attr", "name") in confirmed
    assert ("search2", "query") in confirmed
    assert report["suspect"] == []

    reflected = {(f["url"].rsplit("/", 1)[-1], f["parameter"])
                 for f in report["reflected"]}
    assert ("safe", "q") in reflected
    assert ("safe", "q") not in confirmed

    for finding in report["confirmed"]:
        assert finding["nonce"] in finding["payload"]
        assert finding["negative_control"]["executed"] is False
        assert finding["screenshot"]
        assert finding["timestamp"]

    # Identification header on scanner HTTP requests.
    assert _LabHandler.identify_headers
    assert set(_LabHandler.identify_headers) >= {"Ini-Amin"}

    json_path, md_path = write_reports(report, tmp_path)
    assert json_path.exists() and md_path.exists()
    markdown = render_markdown(report)
    assert "Confirmed XSS" in markdown
    assert "Reflected only" in markdown


def test_no_browser_reflection_only(lab, tmp_path):
    report = XssScanner(_config(lab, tmp_path, browser=False)).run()
    assert report["confirmed"] == []
    assert report["stats"]["browser_confirms"] == 0
    assert report["stats"]["reflected"] >= 3


def test_request_budget_enforced(lab, tmp_path):
    report = XssScanner(
        _config(lab, tmp_path, max_requests=6, browser=False)).run()
    assert report["stats"]["requests"] <= 6
    assert report["stats"]["budget_exhausted"] is True


def test_scope_blocks_external_and_redirect(lab, tmp_path):
    config = _config(lab, tmp_path, browser=False,
                     seeds=[lab + "/", lab + "/redir-out?q=x"])
    report = XssScanner(config).run()
    all_urls = report["pages_crawled_urls"] + [
        f["url"] for f in report["confirmed"] + report["reflected"]]
    assert not any("example.com" in url for url in all_urls)


def test_suspect_when_negative_control_executes(lab, tmp_path):
    def always_true(url: str, nonce: str) -> dict:
        return {"executed": True, "signals": {"dialog": True},
                "screenshot": "/tmp/x.png"}

    report = XssScanner(_config(lab, tmp_path),
                        confirmer=always_true).run()
    assert report["confirmed"] == []
    assert report["suspect"]
    assert all(f["negative_control"]["executed"]
               for f in report["suspect"])


def test_hidden_params_discovery(lab, tmp_path):
    config = _config(lab, tmp_path, seeds=[lab + "/hidden"],
                     hidden_params=True, hidden_max_pages=1)
    report = XssScanner(config, confirmer=fake_confirmer).run()
    confirmed = {(f["url"].rsplit("/", 1)[-1], f["parameter"],
                  f["location"]) for f in report["confirmed"]}
    assert ("hidden", "debug", "hidden") in confirmed


def test_path_append_point(lab, tmp_path):
    config = _config(lab, tmp_path, seeds=[lab + "/path"],
                     path_append=True)
    report = XssScanner(config, confirmer=fake_confirmer).run()
    confirmed = {(f["parameter"], f["location"])
                 for f in report["confirmed"]}
    assert ("(path)", "path") in confirmed


# --------------------------------------------------------------------------
# Phase 2: SPA route discovery and DOM lane
# --------------------------------------------------------------------------

from lasr.xss_scan import (  # noqa: E402
    DomPoint,
    dom_payloads,
    mine_routes_from_bundle,
)

BUNDLE = """
const routes=[{path:`search`,component:S},{path:`login`},
{path:`address/edit/:addressId`},{path:`**`},{path:``}];
search(t){if(t){let i={queryParams:{q:t}};this.router.navigate([`/search`],i)}}
go(){this.router.navigate([`/login`],{queryParams:{redirectUrl:`/basket`}})}
const e=this.route.snapshot.queryParams.error;
fetch(`/rest/products/search`); fetch("/api/Products/1");
const link="#/track-result?id=1";
"""


def test_mine_routes_from_bundle():
    mined = mine_routes_from_bundle(BUNDLE)
    assert {"search", "login", "address/edit/:addressId",
            "track-result"} <= mined["routes"]
    assert "**" not in mined["routes"]
    assert mined["route_params"]["search"] == {"q"}
    assert mined["route_params"]["login"] == {"redirectUrl"}
    assert "error" in mined["global_params"]
    assert "/rest/products/search" in mined["api_paths"]
    assert "/api/Products/1" in mined["api_paths"]


def test_dom_point_build_url_and_dedup():
    point = DomPoint("http://h.test/", "search", "q",
                     "dom-fragment-query", "bundle-assoc")
    assert point.build_url("<svg>") == \
        "http://h.test/#/search?q=%3Csvg%3E"
    assert point.template == "http://h.test/#/search"
    plain = DomPoint("http://h.test/", "search", None, "dom-fragment")
    assert plain.build_url("x y") == "http://h.test/#/search/x%20y"
    query = DomPoint("http://h.test/", "search", "q", "dom-query")
    assert query.build_url("v") == "http://h.test/?q=v#/search"
    assert point.key != query.key


def test_dom_payload_ladder_embeds_canary():
    nonce = "lasr0123456789ab"
    entries = dom_payloads(nonce)
    names = {e["name"] for e in entries}
    assert {"dom-img-onerror", "dom-svg-onload",
            "dom-iframe-javascript"} <= names
    for entry in entries:
        assert xss_canary_js(nonce) in entry["payload"]


class _SpaLabHandler(_LabHandler):
    def do_GET(self):  # noqa: N802
        parts = urlsplit(self.path)
        if parts.path == "/":
            body = ('<html><head><script src="main.js" type="module">'
                    "</script></head><body><app-root></app-root>"
                    "</body></html>")
            encoded = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return
        if parts.path == "/main.js":
            encoded = BUNDLE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/javascript")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            return
        super().do_GET()


@pytest.fixture()
def spa_lab():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _SpaLabHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


class FakeDomBrowser:
    """Marker lands only on the search route q parameter."""

    def __init__(self):
        self.marker_calls = []

    def discover(self, url, wait_ms=900):
        return {"url": url, "error": None,
                "links": [{"href": url + "#/search?q=apple",
                           "text": "Search"}],
                "forms": [],
                "network_urls": [url + "rest/products/search?q=apple"]}

    def marker(self, url, marker, reset_url=None, wait_ms=900):
        self.marker_calls.append(url)
        landed = "#/search?q=" in url
        return {"landed": landed,
                "context": {"tag": "div", "id": None,
                            "snippet": marker} if landed else None,
                "error": None}


def fake_dom_confirmer(url, nonce, reset_url=None):
    executed = "#/search?q=" in url and nonce in url \
        and "lasrbenign123" not in url
    return {"executed": executed,
            "signals": {"dialog": executed, "console": executed,
                        "canary_window": executed},
            "screenshot": "/tmp/dom-shot.png" if executed else None}


def test_dom_lane_discovers_and_confirms(spa_lab, tmp_path):
    config = _config(spa_lab, tmp_path, max_dom_points=40)
    scanner = XssScanner(config, confirmer=fake_dom_confirmer,
                         dom_browser=FakeDomBrowser())
    report = scanner.run()
    discovery = report["discovery"]
    assert discovery["bundles_fetched"] == 1
    assert discovery["routes_bundle"] >= 4
    assert discovery["route_params"]["search"] == ["q"]
    assert report["stats"]["dom_marker_landed"] >= 1

    dom_confirmed = [f for f in report["confirmed"]
                     if f.get("type") == "dom"]
    assert len(dom_confirmed) == 1
    finding = dom_confirmed[0]
    assert finding["route"] == "search"
    assert finding["parameter"] == "q"
    assert finding["location"] == "dom-fragment-query"
    assert finding["negative_control"]["executed"] is False
    assert finding["marker_landing"]["tag"] == "div"
    markdown = render_markdown(report)
    assert "SPA discovery" in markdown
    assert "Type: dom" in markdown


def test_dom_lane_disabled(spa_lab, tmp_path):
    config = _config(spa_lab, tmp_path, dom_lane=False,
                     postmessage=False)
    report = XssScanner(config, confirmer=fake_dom_confirmer,
                        dom_browser=FakeDomBrowser()).run()
    assert report["stats"]["dom_points"] == 0
    assert report["discovery"]["routes_total"] == 0


def test_dom_tabs_default_and_clamp(tmp_path):
    assert _config("http://h.test", tmp_path).dom_tabs == 4
    assert _config("http://h.test", tmp_path, dom_tabs=1).dom_tabs == 1
    assert _config("http://h.test", tmp_path, dom_tabs=99).dom_tabs == 8
    assert _config("http://h.test", tmp_path, dom_tabs=0).dom_tabs == 1
    assert _config("http://h.test", tmp_path, dom_tabs=-3).dom_tabs == 1


def test_dom_tabs_cli_flag_default():
    import argparse

    from lasr.xss_scan import add_xss_scan_parser

    parser = argparse.ArgumentParser()
    add_xss_scan_parser(parser.add_subparsers(dest="cmd"))
    args = parser.parse_args(["xss-scan", "--url", "http://h.test/"])
    assert args.dom_tabs == 4
    args = parser.parse_args(
        ["xss-scan", "--url", "http://h.test/", "--dom-tabs", "1"])
    assert args.dom_tabs == 1


class SlowFakeDomBrowser(FakeDomBrowser):
    """Marker probe that sleeps, tracking peak concurrency."""

    def __init__(self, delay=0.05):
        super().__init__()
        self.delay = delay
        self._lock = threading.Lock()
        self._active = 0
        self.peak = 0

    def marker(self, url, marker, reset_url=None, wait_ms=900):
        import time as _time

        with self._lock:
            self._active += 1
            self.peak = max(self.peak, self._active)
        try:
            _time.sleep(self.delay)
            return super().marker(url, marker, reset_url, wait_ms)
        finally:
            with self._lock:
                self._active -= 1


def _finding_signature(report):
    def sig(finding):
        return (finding.get("type"), finding["url"],
                finding["parameter"], finding["location"],
                finding["status"], finding.get("payload_name"))
    return ([sig(f) for f in report["confirmed"]],
            [sig(f) for f in report["suspect"]],
            [sig(f) for f in report["reflected"]])


def test_dom_lane_parallel_matches_sequential(spa_lab, tmp_path):
    seq_browser = SlowFakeDomBrowser()
    sequential = XssScanner(
        _config(spa_lab, tmp_path / "seq", max_dom_points=40, dom_tabs=1),
        confirmer=fake_dom_confirmer, dom_browser=seq_browser).run()
    assert seq_browser.peak == 1

    par_browser = SlowFakeDomBrowser()
    parallel = XssScanner(
        _config(spa_lab, tmp_path / "par", max_dom_points=40, dom_tabs=4),
        confirmer=fake_dom_confirmer, dom_browser=par_browser).run()
    assert par_browser.peak > 1

    # Same findings, same order, same counts; only timing differs.
    assert _finding_signature(parallel) == _finding_signature(sequential)
    for key in ("dom_points", "dom_marker_probed", "dom_marker_landed",
                "browser_confirms", "browser_navigations",
                "confirmed", "suspect", "reflected"):
        assert parallel["stats"][key] == sequential["stats"][key], key
    assert parallel["stats"]["dom_tabs"] == 4
    assert parallel["stats"]["dom_lane_seconds"] < \
        sequential["stats"]["dom_lane_seconds"] * 0.7


# --------------------------------------------------------------------------
# Phase 3: POST forms, stored lane, identity separation
# --------------------------------------------------------------------------

from lasr.xss_scan import PostForm, parse_identity_spec  # noqa: E402


def test_parse_identity_spec_shapes(tmp_path):
    cookie = parse_identity_spec("session=abc123; theme=dark", "A")
    assert cookie.cookies == {"session": "abc123", "theme": "dark"}
    header = parse_identity_spec("Authorization: Bearer xyz", "B")
    assert header.headers == {"Authorization": "Bearer xyz"}
    folded = parse_identity_spec("Cookie: session=abc; x=1", "A")
    assert folded.cookies == {"session": "abc", "x": "1"}
    header_file = tmp_path / "identity.txt"
    header_file.write_text("Cookie: session=filevalue\nX-Api-Key: k\n")
    from_file = parse_identity_spec(str(header_file), "A")
    assert from_file.cookies == {"session": "filevalue"}
    assert from_file.headers == {"X-Api-Key": "k"}


def test_post_form_build_fields_preserves_csrf():
    form = PostForm(
        page_url="http://h.test/guestbook",
        action="http://h.test/comment",
        fields=[("csrf", "tok123", "hidden"),
                ("comment", "", "textarea"),
                ("email", "", "email"),
                ("name", "", "text")])
    built = dict(form.build_fields("comment", "<svg>"))
    assert built["csrf"] == "tok123"
    assert built["comment"] == "<svg>"
    assert built["email"] == "lasr-test@example.com"
    assert built["name"] == "lasrtest"
    assert form.injectable_fields() == ["comment", "email", "name"]


def test_stored_and_post_cli_defaults():
    import argparse

    from lasr.xss_scan import add_xss_scan_parser

    parser = argparse.ArgumentParser()
    add_xss_scan_parser(parser.add_subparsers(dest="cmd"))
    args = parser.parse_args(["xss-scan", "--url", "http://h.test/"])
    assert args.stored is False
    assert args.no_post is False
    assert args.max_stored_plants == 20
    assert args.identity_a == "" and args.identity_b == ""
    args = parser.parse_args(
        ["xss-scan", "--url", "http://h.test/", "--stored",
         "--max-stored-plants", "5"])
    assert args.stored is True and args.max_stored_plants == 5
    config = XssScanConfig(seeds=["http://h.test/"])
    assert config.stored is False and config.post_forms is True


class _GuestbookHandler(BaseHTTPRequestHandler):
    comments: list[dict] = []
    safe_comments: list[str] = []
    cookies_seen: list[str] = []
    next_id = 1

    def _send(self, body: str, status: int = 200):
        encoded = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):  # noqa: N802
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        type(self).cookies_seen.append(self.headers.get("Cookie", ""))
        if parts.path == "/":
            self._send(
                "<html><body>"
                '<a href="/guestbook">guestbook</a>'
                '<a href="/safe-guestbook">safe</a>'
                '<a href="/post-search-page">search</a>'
                '<form action="/upload" method="post" '
                'enctype="multipart/form-data">'
                '<input name="file" type="file"></form>'
                '<form action="/login" method="post">'
                '<input name="user"><input name="pass" type="password">'
                "</form>"
                "</body></html>")
        elif parts.path == "/guestbook":
            rows = "".join(
                f'<div class="comment">{c["text"]} '
                f'<a href="/delete?id={c["id"]}">delete</a></div>'
                for c in type(self).comments)
            self._send(
                "<html><body>" + rows +
                '<form action="/comment" method="post">'
                '<input type="hidden" name="csrf" value="tok123">'
                '<textarea name="comment"></textarea>'
                '<input type="submit" value="Post"></form>'
                "</body></html>")
        elif parts.path == "/safe-guestbook":
            rows = "".join(
                f'<div class="comment">{html.escape(text)}</div>'
                for text in type(self).safe_comments)
            self._send(
                "<html><body>" + rows +
                '<form action="/safe-comment" method="post">'
                '<textarea name="comment"></textarea>'
                '<input type="submit" value="Post"></form>'
                "</body></html>")
        elif parts.path == "/post-search-page":
            self._send(
                "<html><body>"
                '<form action="/post-search" method="post">'
                '<input name="q" type="text">'
                '<input type="submit" value="Search"></form>'
                "</body></html>")
        elif parts.path == "/delete":
            delete_id = int(query.get("id", ["0"])[0])
            type(self).comments = [
                c for c in type(self).comments if c["id"] != delete_id]
            self._send("<html><body>deleted</body></html>")
        else:
            self._send("<html><body>not found</body></html>", 404)

    def do_POST(self):  # noqa: N802
        parts = urlsplit(self.path)
        type(self).cookies_seen.append(self.headers.get("Cookie", ""))
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if parts.path == "/comment":
            if form.get("csrf", [""])[0] != "tok123":
                self._send("<html><body>bad csrf</body></html>", 403)
                return
            type(self).comments.append({
                "id": type(self).next_id,
                "text": form.get("comment", [""])[0]})
            type(self).next_id += 1
            self.send_response(303)
            self.send_header("Location", "/guestbook")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif parts.path == "/safe-comment":
            type(self).safe_comments.append(form.get("comment", [""])[0])
            self.send_response(303)
            self.send_header("Location", "/safe-guestbook")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif parts.path == "/post-search":
            self._send("<html><body><p>"
                       + form.get("q", [""])[0]
                       + "</p></body></html>")
        else:
            self._send("<html><body>not found</body></html>", 404)

    def log_message(self, *args):
        pass


@pytest.fixture()
def guestbook_lab():
    _GuestbookHandler.comments = []
    _GuestbookHandler.safe_comments = []
    _GuestbookHandler.cookies_seen = []
    _GuestbookHandler.next_id = 1
    server = ThreadingHTTPServer(("127.0.0.1", 0), _GuestbookHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


class FakePhase3Confirmer:
    """Browser stand-in: execution iff nonce renders with a raw tag."""

    def __init__(self):
        self.identity_switches: list[list[str]] = []

    def set_identity(self, cookies, origin_url=None):
        self.identity_switches.append(
            sorted(c["name"] for c in cookies))
        return {"cookie_count": len(cookies)}

    def _verdict(self, body: str, nonce: str) -> dict:
        executed = nonce in body and ("<svg" in body or "<img" in body)
        return {"executed": executed,
                "signals": {"dialog": executed, "console": executed,
                            "canary_window": executed},
                "screenshot": "/tmp/phase3-shot.png" if executed else None}

    def __call__(self, url, nonce, reset_url=None):
        with urllib.request.urlopen(url, timeout=5) as response:
            body = response.read().decode("utf-8", "replace")
        return self._verdict(body, nonce)

    def post_probe(self, page_url, action_url, fields, nonce,
                   wait_ms=750):
        from urllib.parse import urlencode

        request = urllib.request.Request(
            action_url, data=urlencode(fields).encode(), method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"})
        with urllib.request.urlopen(request, timeout=5) as response:
            body = response.read().decode("utf-8", "replace")
        return self._verdict(body, nonce)

    def marker(self, url, marker, reset_url=None, wait_ms=900):
        with urllib.request.urlopen(url, timeout=5) as response:
            body = response.read().decode("utf-8", "replace")
        return {"landed": marker in body, "context": None, "error": None}


def test_post_and_stored_lane_with_identities(guestbook_lab, tmp_path):
    config = _config(
        guestbook_lab, tmp_path, dom_lane=False, stored=True,
        max_stored_plants=30,
        identity_a="session=alice-secret-value",
        identity_b="session=bob-secret-value")
    confirmer = FakePhase3Confirmer()
    report = XssScanner(config, confirmer=confirmer,
                        dom_browser=confirmer).run()
    stats = report["stats"]
    assert stats["post_forms"] == 3
    assert stats["post_forms_skipped_multipart"] == 1
    assert stats["post_forms_skipped_sensitive"] == 1
    assert stats["stored_plants"] > 0
    assert stats["stored_confirmed"] == 1

    by_type = {}
    for finding in report["confirmed"]:
        by_type.setdefault(finding.get("type"), []).append(finding)
    # /post-search reflects directly; /comment confirms via the
    # redirect render of the stored comment (also recorded as plant).
    post_reflected = by_type.get("post-reflected", [])
    assert {f["parameter"] for f in post_reflected} == {"q", "comment"}

    stored = by_type["stored"][0]
    assert stored["parameter"] == "comment"
    assert stored["render_url"].endswith("/guestbook")
    assert stored["planter_identity"] == "A"
    assert stored["viewer_identity"] == "B"
    assert stored["negative_control"]["executed"] is False
    assert stored["cleanup_status"] == "cleaned"
    assert stored["screenshot"]

    # Escaped stored surface: rendered but never confirmed.
    safe = [f for f in report["reflected"]
            if f.get("type") == "stored"
            and f["url"].endswith("/safe-comment")]
    assert len(safe) == 1
    assert safe[0]["cleanup_status"] in ("no_delete_path", "not_cleaned")

    # Plants recorded with cleanup status; guestbook cleaned out.
    assert report["plants"]
    assert all(p["cleanup_status"] != "pending"
               for p in report["plants"])
    assert _GuestbookHandler.comments == []

    # Both identities actually used over HTTP; values never reported.
    assert any("alice-secret-value" in c
               for c in _GuestbookHandler.cookies_seen)
    assert any("bob-secret-value" in c
               for c in _GuestbookHandler.cookies_seen)
    import json as _json

    serialized = _json.dumps(report) + render_markdown(report)
    assert "alice-secret-value" not in serialized
    assert "bob-secret-value" not in serialized
    assert report["identities"]["planter"] == "A"
    assert report["identities"]["viewer"] == "B"
    assert "Stored plants" in render_markdown(report)


def test_stored_lane_off_by_default(guestbook_lab, tmp_path):
    config = _config(guestbook_lab, tmp_path, dom_lane=False)
    report = XssScanner(config, confirmer=FakePhase3Confirmer()).run()
    assert report["stats"]["stored_plants"] == 0
    # POST-probe submissions are still recorded and cleaned up.
    assert report["plants"]
    assert all(p["kind"].startswith("post-")
               for p in report["plants"])
    assert all(p["cleanup_status"] != "pending"
               for p in report["plants"])
    assert _GuestbookHandler.comments == []
    assert not [f for f in report["confirmed"]
                if f.get("type") == "stored"]
    # POST-reflected still runs without --stored.
    assert [f for f in report["confirmed"]
            if f.get("type") == "post-reflected"]


# --------------------------------------------------------------------------
# Phase 4: API/JSON stored lane
# --------------------------------------------------------------------------

from lasr.xss_scan import (  # noqa: E402
    ApiEndpoint, api_fields_for, classify_api_endpoint, parse_openapi,
)


@pytest.mark.parametrize("method,path,expected", [
    ("POST", "/api/Feedbacks", "content"),
    ("PUT", "/rest/products/{id}/reviews", "content"),
    ("POST", "/api/Complaints", "content"),
    ("PATCH", "/api/profile", "content"),
    ("POST", "/api/Users", "register"),
    ("POST", "/api/auth/register", "register"),
    ("POST", "/rest/user/login", "login"),
    ("POST", "/api/Orders", None),
    ("POST", "/rest/basket/{id}/checkout", None),
    ("POST", "/api/Products", None),
    ("POST", "/rest/products/search", None),
    ("DELETE", "/api/Feedbacks/{id}", None),
    ("GET", "/api/Feedbacks", None),
    ("POST", "/api/Addresss", None),
    ("POST", "/rest/deluxe-membership", None),
    ("POST", "/rest/wallet/balance", None),
    ("POST", "/rest/saveLoginIp", None),
])
def test_classify_api_endpoint(method, path, expected):
    assert classify_api_endpoint(method, path) == expected


def test_api_fields_schema_first_then_heuristic():
    schema_ep = ApiEndpoint(
        method="POST", path="/api/Feedbacks", source="openapi",
        fields=["id", "comment", "rating", "UserId"])
    assert api_fields_for(schema_ep) == ["comment"]
    bare = ApiEndpoint(method="PUT", path="/rest/products/{id}/reviews",
                       source="bundle/network")
    assert api_fields_for(bare)[0] == "message"


def test_parse_openapi_endpoints_and_refs():
    doc = {
        "openapi": "3.0.0",
        "paths": {
            "/api/feedback": {"post": {"requestBody": {"content": {
                "application/json": {"schema": {
                    "$ref": "#/components/schemas/Feedback"}}}}}},
            "/api/orders": {"post": {"requestBody": {"content": {
                "application/json": {"schema": {"type": "object",
                    "properties": {"total": {"type": "number"}}}}}}}},
        },
        "components": {"schemas": {"Feedback": {
            "type": "object", "required": ["comment", "rating"],
            "properties": {"comment": {"type": "string"},
                           "rating": {"type": "integer"}}}}},
    }
    endpoints = parse_openapi(doc)
    by_path = {e.path: e for e in endpoints}
    assert by_path["/api/feedback"].kind == "content"
    assert by_path["/api/feedback"].fields == ["comment", "rating"]
    assert by_path["/api/feedback"].required == ["comment", "rating"]
    assert "/api/orders" not in by_path


def test_api_cli_defaults_off():
    import argparse

    from lasr.xss_scan import add_xss_scan_parser

    parser = argparse.ArgumentParser()
    add_xss_scan_parser(parser.add_subparsers(dest="cmd"))
    args = parser.parse_args(["xss-scan", "--url", "http://h.test/"])
    assert args.api_stored is False
    assert args.register is False
    assert args.api_config == ""
    args = parser.parse_args(
        ["xss-scan", "--url", "http://h.test/", "--api-stored",
         "--register"])
    assert args.api_stored is True and args.register is True
    config = XssScanConfig(seeds=["http://h.test/"])
    assert config.api_stored is False and config.register is False


class _ApiLabHandler(BaseHTTPRequestHandler):
    users: dict = {}
    feedbacks: list = []
    next_id = 1
    auth_seen: list = []

    def log_message(self, *args):
        pass

    def _json(self, status, payload):
        body = __import__("json").dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return __import__("json").loads(raw)
        except ValueError:
            return {}

    def do_GET(self):  # noqa: N802
        path = urlsplit(self.path).path
        type(self).auth_seen.append(self.headers.get("Authorization"))
        if path == "/":
            body = (b'<html><head><script src="/main.js"></script>'
                    b'</head><body>spa</body></html>')
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/main.js":
            body = (b"const r=[{path:`about`},{path:`contact`}];"
                    b"fetch(`/api/Feedbacks`);fetch(`/api/Users`);"
                    b"fetch(`/rest/user/login`);"
                    b"fetch(`/api/SecurityQuestions`);"
                    b"fetch(`/rest/captcha`);")
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/SecurityQuestions":
            self._json(200, {"data": [{"id": 2, "question": "q?"}]})
        elif path == "/rest/captcha":
            self._json(200, {"captchaId": 7, "captcha": "2+3*2"})
        elif path == "/api/Feedbacks":
            self._json(200, {"data": list(type(self).feedbacks)})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        path = urlsplit(self.path).path
        type(self).auth_seen.append(self.headers.get("Authorization"))
        data = self._body()
        if path == "/api/Users":
            if not data.get("securityQuestion"):
                return self._json(400, {"error": "securityQuestion"})
            uid = len(type(self).users) + 1
            type(self).users[data["email"]] = {
                "password": data["password"], "id": uid}
            return self._json(201, {"data": {"id": uid}})
        if path == "/rest/user/login":
            user = type(self).users.get(data.get("email"))
            if not user or user["password"] != data.get("password"):
                return self._json(401, {"error": "bad login"})
            return self._json(200, {"authentication": {
                "token": f"secret-token-{user['id']}-abcdefgh",
                "bid": user["id"]}})
        if path == "/api/Feedbacks":
            if "rating" not in data or not data.get("comment"):
                return self._json(400, {"error": "comment+rating"})
            if data.get("captchaId") != 7 or data.get("captcha") != "8":
                return self._json(401, {"error": "captcha"})
            item = {"id": type(self).next_id,
                    "comment": data["comment"],
                    "rating": data["rating"]}
            type(self).next_id += 1
            type(self).feedbacks.append(item)
            return self._json(201, {"data": item})
        return self._json(404, {"error": "not found"})

    def do_DELETE(self):  # noqa: N802
        path = urlsplit(self.path).path
        if path.startswith("/api/Feedbacks/"):
            fid = int(path.rsplit("/", 1)[1])
            type(self).feedbacks = [
                f for f in type(self).feedbacks if f["id"] != fid]
            return self._json(200, {"data": "deleted"})
        return self._json(404, {"error": "not found"})


@pytest.fixture()
def api_lab():
    _ApiLabHandler.users = {}
    _ApiLabHandler.feedbacks = []
    _ApiLabHandler.next_id = 1
    _ApiLabHandler.auth_seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _ApiLabHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


class FakeApiConfirmer(FakePhase3Confirmer):
    """Render = feedback comments as raw HTML (the about carousel)."""

    def __init__(self, base):
        super().__init__()
        self.base = base
        self.storage_keys: list[list[str]] = []

    def set_identity(self, cookies, origin_url=None, local_storage=None):
        self.storage_keys.append(sorted((local_storage or {}).keys()))
        return super().set_identity(cookies, origin_url)

    def _rendered(self):
        import json as _json

        with urllib.request.urlopen(
                self.base + "/api/Feedbacks", timeout=5) as response:
            data = _json.loads(response.read())["data"]
        return "".join(f"<figure>{item['comment']}</figure>"
                       for item in data)

    def __call__(self, url, nonce, reset_url=None):
        return self._verdict(self._rendered(), nonce)

    def marker(self, url, marker, reset_url=None, wait_ms=900):
        return {"landed": marker in self._rendered(),
                "context": {"tag": "figure"}, "error": None}


def test_api_stored_lane_register_and_confirm(api_lab, tmp_path):
    config = _config(api_lab, tmp_path, post_forms=False,
                     api_stored=True, register=True,
                     max_stored_plants=30, max_dom_points=0)
    confirmer = FakeApiConfirmer(api_lab)
    report = XssScanner(config, confirmer=confirmer,
                        dom_browser=confirmer).run()
    stats = report["stats"]
    assert stats["api_accounts_created"] == 2
    assert stats["api_confirmed"] == 1
    assert stats["api_rendered"] >= 1

    confirmed = [f for f in report["confirmed"]
                 if f.get("type") == "stored-api"]
    assert len(confirmed) == 1
    finding = confirmed[0]
    assert finding["parameter"] == "comment"
    assert finding["planter_identity"] == "A"
    assert finding["viewer_identity"] == "B"
    assert finding["negative_control"]["executed"] is False
    assert finding["cleanup_status"] == "cleaned"
    assert _ApiLabHandler.feedbacks == []
    assert len(_ApiLabHandler.users) == 2
    # Bearer auth actually used; token seeded to browser storage.
    assert any(a and a.startswith("Bearer secret-token-")
               for a in _ApiLabHandler.auth_seen)
    assert any(keys == ["token"] for keys in confirmer.storage_keys)

    import json as _json

    serialized = _json.dumps(report) + render_markdown(report)
    assert "secret-token" not in serialized
    assert "Lasr!" not in serialized
    assert "@example.com" not in serialized
    assert report["api_lane"]["accounts"][0]["label"] == "A"
    assert "account_not_deleted" in serialized


def test_api_lane_off_by_default(api_lab, tmp_path):
    config = _config(api_lab, tmp_path, post_forms=False,
                     max_dom_points=0)
    confirmer = FakeApiConfirmer(api_lab)
    report = XssScanner(config, confirmer=confirmer,
                        dom_browser=confirmer).run()
    assert report["stats"]["api_plants"] == 0
    assert report["stats"]["api_accounts_created"] == 0
    assert _ApiLabHandler.users == {}
    assert _ApiLabHandler.feedbacks == []


# --------------------------------------------------------------------------
# API stored render discovery: all routes, scoring, detail, interaction
# --------------------------------------------------------------------------

def _render_scanner(tmp_path, **overrides):
    config = XssScanConfig(
        seeds=["http://h.test/"], scope_hosts=["h.test"],
        out_dir=tmp_path, browser=True, dom_lane=False,
        api_stored=True, post_forms=False, stored=False,
        rate=0, **overrides)
    return XssScanner(config)


def test_api_render_candidates_all_routes_scored_and_capped(tmp_path):
    from lasr.xss_scan import ApiEndpoint

    scanner = _render_scanner(tmp_path, max_api_render_routes=24)
    scanner._spa_routes = [
        "login", "about", "comments", "comments/:id", "settings",
        "logout", "checkout", "unrelated-thing"]
    scanner._crawled_urls = [
        "http://h.test/", "http://h.test/guestbook",
        "http://h.test/item/5", "http://h.test/reflect?q=hello",
        "http://h.test/logout", "http://other.test/comments"]
    endpoint = ApiEndpoint(
        method="POST", path="/api/comments", source="openapi",
        fields=["comment"], render_routes=["feedback/{id}"])
    candidates = scanner._api_render_candidates(
        endpoint, field="comment", plant_id=42)
    urls = [c["url"] for c in candidates]
    # Operator detail route with plant id substituted ranks first.
    assert urls[0] == "http://h.test/#/feedback/42"
    assert candidates[0]["detail_template"] == \
        "http://h.test/#/feedback/{plant_id}"
    # Content routes outrank login and unrelated routes, but every
    # discovered route is still a candidate inside the cap.
    assert urls.index("http://h.test/#/comments") < \
        urls.index("http://h.test/#/login")
    assert "http://h.test/#/unrelated-thing" in urls
    assert "http://h.test/guestbook" in urls
    # Detail templates from SPA and crawled shapes take the plant id.
    assert "http://h.test/#/comments/42" in urls
    assert "http://h.test/item/42" in urls
    detail = [c for c in candidates
              if c["url"] == "http://h.test/#/comments/42"][0]
    assert detail["detail_template"] == \
        "http://h.test/#/comments/{plant_id}"
    # Guessed detail shapes are present but below proven list routes.
    assert "http://h.test/comments/42" in urls
    assert urls.index("http://h.test/#/comments") < \
        urls.index("http://h.test/comments/42")
    # Transactional and out-of-scope routes are never candidates.
    assert not any("logout" in u or "checkout" in u for u in urls)
    assert not any("other.test" in u for u in urls)
    # Cap is honored and config clamps it.
    scanner.config.max_api_render_routes = 3
    assert len(scanner._api_render_candidates(
        endpoint, field="comment", plant_id=42)) == 3
    clamped = XssScanConfig(seeds=["http://h.test/"],
                            max_api_render_routes=999,
                            max_api_render_interactions=999)
    assert clamped.max_api_render_routes == 64
    assert clamped.max_api_render_interactions == 30


class _FakeApiFetcher:
    """In-memory API: plant, read back, delete, no render in HTML."""

    def __init__(self):
        self.items = []
        self.next_id = 1
        self.requests = 0
        self.identities = None

    def request_json(self, method, url, payload=None, identity=None):
        import json as _json

        from lasr.xss_scan import FetchResult
        self.requests += 1
        path = urlsplit(url).path
        if method == "POST":
            item = {"id": self.next_id, **(payload or {})}
            self.next_id += 1
            self.items.append(item)
            return FetchResult(url, 201, _json.dumps(item),
                               "application/json", url)
        if method == "DELETE":
            item_id = int(path.rsplit("/", 1)[1])
            self.items = [i for i in self.items
                          if i["id"] != item_id]
            return FetchResult(url, 200, "{}", "application/json", url)
        return FetchResult(url, 200, _json.dumps(self.items),
                           "application/json", url)

    def fetch(self, url, identity=None, **kwargs):
        from lasr.xss_scan import FetchResult
        self.requests += 1
        return FetchResult(url, 200, "<html><body>plain</body></html>",
                           "text/html", url)


def test_api_find_render_detail_link_jumps_queue(tmp_path):
    from lasr.xss_scan import ApiEndpoint

    scanner = _render_scanner(tmp_path)
    scanner.fetcher = _FakeApiFetcher()
    scanner.fetcher.items = [{"id": 7, "comment": "lasrapimarker"}]
    scanner._spa_routes = ["about", "comments"]
    checked = []

    class FakeBrowser:
        def render_marker(self, url, marker, wait_ms=900,
                          max_interactions=12, plant_id=None,
                          known_api_paths=None):
            checked.append(url)
            if url.endswith("/#/comments"):
                return {"landed": False, "context": None,
                        "interaction": {
                            "search": False, "clicks": 0,
                            "network_correlated": True,
                            "api_paths": ["/api/comments"]},
                        "detail_links": ["http://h.test/comments/7"],
                        "error": None}
            if url == "http://h.test/comments/7":
                return {"landed": True,
                        "context": {"tag": "div"},
                        "interaction": {
                            "search": True, "clicks": 2,
                            "network_correlated": False,
                            "api_paths": []},
                        "detail_links": [], "error": None}
            return {"landed": False, "context": None,
                    "interaction": {"search": False, "clicks": 0,
                                    "network_correlated": False,
                                    "api_paths": []},
                    "detail_links": [], "error": None}

    scanner._dom_browser = FakeBrowser()
    endpoint = ApiEndpoint(method="POST", path="/api/comments",
                           source="openapi", fields=["comment"])
    render = scanner._api_find_render(
        endpoint, "lasrapimarker", field="comment", plant_id=7)
    assert render["url"] == "http://h.test/comments/7"
    assert render["via"] == "search-ui"
    assert render["detail_template"] == \
        "http://h.test/comments/{plant_id}"
    assert render["interaction"]["clicks"] == 2
    # The detail link was checked right after the correlated list
    # route, ahead of the remaining ranked candidates.
    assert checked.index("http://h.test/comments/7") == \
        checked.index("http://h.test/#/comments") + 1
    assert scanner.stats["api_render_network_correlated"] == 1
    assert scanner.stats["api_render_interactions"] == 3


def test_api_point_replays_search_and_detail_per_plant(tmp_path):
    from lasr.xss_scan import ApiEndpoint

    scanner = _render_scanner(
        tmp_path, identity_a="planter=1", identity_b="viewer=2",
        max_payloads_per_point=2, bypass=False,
        max_stored_plants=10)
    fetcher = _FakeApiFetcher()
    scanner.fetcher = fetcher
    identities_seen = []
    confirm_calls = []

    class FakeBrowser:
        def set_identity(self, cookies, origin_url=None,
                         local_storage=None):
            identities_seen.append(
                sorted(c["name"] for c in cookies))
            return {}

        def render_marker(self, url, marker, wait_ms=900,
                          max_interactions=12, plant_id=None,
                          known_api_paths=None):
            return {"landed": True, "context": {"tag": "div"},
                    "interaction": {
                        "search": True, "clicks": 2,
                        "network_correlated": True,
                        "api_paths": ["/api/comments"]},
                    "detail_links": [], "error": None}

        def render_confirm(self, url, nonce, wait_ms=750,
                           interaction=None, search_term=None,
                           api_urls=None):
            confirm_calls.append({
                "url": url, "nonce": nonce,
                "interaction": interaction,
                "search_term": search_term, "api_urls": api_urls})
            executed = search_term == nonce and any(
                nonce in str(item.get("comment", ""))
                for item in fetcher.items)
            return {"executed": executed,
                    "signals": {"canary_window": executed},
                    "screenshot": None, "evidence_sha256": None,
                    "error": None}

    browser = FakeBrowser()
    scanner._confirmer = browser
    scanner._dom_browser = browser
    endpoint = ApiEndpoint(
        method="POST", path="/api/comments", source="openapi",
        fields=["comment"], render_routes=["comments/{id}"])
    finding = scanner.test_api_point(endpoint, "comment")
    assert finding["status"] == "confirmed"
    assert finding["render_via"] == "network-correlated"
    assert finding["planter_identity"] == "A"
    assert finding["viewer_identity"] == "B"
    assert finding["negative_control"]["executed"] is False
    assert finding["cleanup_status"] == "cleaned"
    assert fetcher.items == []
    # Payload and control each view their own detail URL, search for
    # their own token, and replay the recorded plan as viewer B.
    payload_call, control_call = confirm_calls
    assert payload_call["url"] != control_call["url"]
    assert payload_call["search_term"] == payload_call["nonce"]
    assert control_call["search_term"].startswith("lasrbenign")
    # Recorded 2 clicks plus margin for the payload plant sitting
    # after the marker plant in an append-ordered list.
    assert payload_call["interaction"]["clicks"] == 5
    assert payload_call["api_urls"][0].endswith("/api/comments")
    assert ["viewer"] in identities_seen


def test_render_js_helpers_are_scoped_and_safe():
    from lasr.xss_scan import (_render_click_js, _render_marker_js,
                               _render_network_js, _render_search_js)

    click = _render_click_js()
    assert "load more" in click and "next" in click
    assert "delete" in click and "logout" in click
    assert "payment" in click and "javascript:" in click
    search = _render_search_js("lasrmarker")
    assert "searchbox" in search and "lasrmarker" in search
    assert "pass" in search  # credential fields excluded by hint
    assert "method === 'get'" in search  # POST forms not submitted
    network = _render_network_js("lasrmarker", ["/api/comments"])
    assert "performance.getEntriesByType('resource')" in network
    assert "cache: 'reload'" in network
    assert "u.origin !== location.origin" in network
    assert "contains_marker" in network
    marker = _render_marker_js("lasrmarker", 42)
    assert "detail_links" in marker and "innerText" in marker


def test_browser_render_marker_search_then_pagination(tmp_path):
    from lasr.xss_scan import BrowserConfirmer

    confirmer = object.__new__(BrowserConfirmer)
    confirmer.workspace = tmp_path
    confirmer._fresh_tab = lambda url=None: "tab-1"
    confirmer._close_tab = lambda tab_id: None
    state = {"probes": 0, "clicks": 0}

    class StubTool:
        def execute(self, args, ctx):
            js = args.get("js") or ""
            if "detail_links" in js:
                state["probes"] += 1
                found = ({"tag": "div", "id": None, "snippet": "m"}
                         if state["clicks"] >= 2 else None)
                return {"result": {"found": found,
                                   "detail_links": [],
                                   "url": "http://h.test/#/comments"}}
            if "performance.getEntriesByType" in js:
                return {"result": [{
                    "url": "http://h.test/api/comments",
                    "path": "/api/comments", "status": 200,
                    "contains_marker": False, "known": True}]}
            if "searchbox" in js:
                return {"result": {"searched": True,
                                   "submitted": True, "name": "q"}}
            if "load more" in js:
                state["clicks"] += 1
                return {"result": {"clicked": "label",
                                   "label": "Load more"}}
            return {"result": None}

    confirmer._tool = StubTool()
    result = confirmer.render_marker(
        "http://h.test/#/comments", "lasrmarker", wait_ms=0,
        max_interactions=5, plant_id=7,
        known_api_paths=["/api/comments"])
    assert result["landed"] is True
    assert result["interaction"] == {
        "search": True, "clicks": 2,
        "network_correlated": False, "api_paths": []}


def test_browser_render_confirm_replays_plan(tmp_path):
    from lasr.xss_scan import BrowserConfirmer

    confirmer = object.__new__(BrowserConfirmer)
    confirmer.workspace = tmp_path
    confirmer._fresh_tab = lambda url=None: "tab-1"
    confirmer._close_tab = lambda tab_id: None
    steps = []
    state = {"canary_checks": 0}

    class StubTool:
        def execute(self, args, ctx):
            action = args.get("action")
            if action == "xss_probe":
                steps.append("probe")
                return {"executed": False, "signals": {},
                        "screenshot": None, "evidence_sha256": None}
            if action == "goto":
                steps.append("goto")
                return {"url": args["url"]}
            if action == "screenshot":
                steps.append("screenshot")
                return {"path": "screenshots/x.png",
                        "evidence_sha256": "abc"}
            js = args.get("js") or ""
            if "data-lasr-xss" in js:
                state["canary_checks"] += 1
                steps.append("canary")
                return {"result": "lasrnonce123"
                        if state["canary_checks"] >= 3 else None}
            if "cache: 'reload'" in js:
                steps.append("refresh")
                return {"result": []}
            if "searchbox" in js:
                steps.append("search")
                return {"result": {"searched": True}}
            if "load more" in js:
                steps.append("click")
                return {"result": {"clicked": "label"}}
            return {"result": None}

    confirmer._tool = StubTool()
    result = confirmer.render_confirm(
        "http://h.test/#/comments/7", "lasrnonce123", wait_ms=0,
        interaction={"search": True, "clicks": 1,
                     "network_correlated": True,
                     "api_paths": ["/api/comments"]},
        search_term="lasrnonce123",
        api_urls=["http://h.test/api/comments"])
    assert result["executed"] is True
    assert result["signals"]["canary_window"] is True
    assert steps == ["probe", "refresh", "goto", "canary", "search",
                     "canary", "click", "canary", "screenshot"]


# --------------------------------------------------------------------------
# Phase 5: filter profiling and tier-2 bypass variants
# --------------------------------------------------------------------------

def test_profile_filter_classifies_stripped_encoded_blocked():
    nonce = "lasr0123456789ab"
    stripped = profile_filter([{
        "payload": f'<svg onload="x{nonce}">', "status": 200,
        "body": f"<p>{nonce}</p>", "nonce": nonce}],
        {"<": "raw", '"': "raw"}, 200)
    assert stripped["tags"] == "stripped"
    assert stripped["waf_blocked"] is False

    encoded = profile_filter([{
        "payload": f'<svg onload="x{nonce}">', "status": 200,
        "body": f"<p>&lt;svg onload=&quot;x{nonce}&quot;&gt;</p>",
        "nonce": nonce}], {"<": "encoded", '"': "encoded"}, 200)
    assert encoded["tags"] == "encoded"
    assert encoded["quotes"] == "encoded"

    blocked = profile_filter([{
        "payload": f'<script>{nonce}</script>', "status": 403,
        "body": "blocked", "nonce": nonce}], {}, 200)
    assert blocked["waf_blocked"] is True
    assert blocked["blocked_statuses"] == [403]
    # Payload and benign both blocked is not a WAF signature.
    assert profile_filter([{
        "payload": "x", "status": 403, "body": "",
        "nonce": nonce}], {}, 403)["waf_blocked"] is False


def test_profile_filter_keyword_and_handler_removal():
    nonce = "lasr0123456789ab"
    profile = profile_filter([{
        "payload": f'<svg onload="x{nonce}">', "status": 200,
        "body": f"<svg>{nonce}</svg>", "nonce": nonce}],
        {"<": "raw"}, 200)
    assert profile["tags"] == "raw"
    assert profile["event_handlers_removed"] is True
    assert "onload" in profile["keywords_removed"]


def test_bypass_variants_conditioned_on_keyword_removal():
    nonce = "lasr0123456789ab"
    plain = bypass_payloads("html", nonce, {"tags": "raw"})
    assert not any("nested-keyword" in e["name"] for e in plain)
    assert all(nonce in e["payload"] for e in plain)
    assert len({e["name"] for e in plain}) == len(plain)

    removed = bypass_payloads(
        "html", nonce,
        {"tags": "raw", "keywords_removed": ["script", "onerror"]})
    names = [e["name"] for e in removed]
    assert "bypass-nested-keyword-script" in names
    assert "bypass-nested-keyword-onerror" in names
    script_variant = next(e for e in removed
                          if e["name"] == "bypass-nested-keyword-script")
    # Removing the inner keyword once rejoins a live script tag.
    assert script_variant["payload"].replace("script", "", 1) \
        .startswith("<script>")


def test_bypass_variants_context_and_polyglot_last():
    nonce = "lasr0123456789ab"
    attr = bypass_payloads("attr-dq", nonce, {})
    assert attr[0]["name"].startswith("bypass-dq-")
    assert attr[-1]["name"] == "bypass-polyglot"
    script = bypass_payloads("script", nonce, {})
    assert any("backtick" in e["name"] for e in script)


def test_parse_retry_after():
    assert parse_retry_after("5") == 5.0
    assert parse_retry_after("9999") == 60.0
    assert parse_retry_after(None) is None
    assert parse_retry_after("garbage") is None


class _WafHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        query = parse_qs(urlsplit(self.path).query)
        value = query.get("q", [""])[0]
        if any(word in value for word in
               ("onload", "onerror", "ontoggle", "<script")):
            body = b"blocked"
            self.send_response(403)
            self.send_header("Retry-After", "0")
        else:
            body = f"<html><body><p>{value}</p></body></html>".encode()
            self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def waf_lab():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _WafHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def _waf_confirmer(url, nonce, reset_url=None):
    decoded = unquote(url)
    executed = "OnLoAd" in decoded and nonce in decoded
    return {"executed": executed,
            "signals": {"dialog": executed, "console": executed,
                        "canary_window": executed},
            "screenshot": None, "evidence_sha256": None}


def test_bypass_tier2_defeats_keyword_waf(waf_lab, tmp_path):
    config = XssScanConfig(
        seeds=[f"{waf_lab}/waf?q=test"], out_dir=tmp_path,
        rate=0, dom_lane=False, post_forms=False)
    scanner = XssScanner(config, confirmer=_waf_confirmer)
    point = InjectionPoint(url=f"{waf_lab}/waf?q=test", param="q",
                           location="query",
                           base_params=[("q", "test")])
    finding = scanner.test_point(point)
    assert finding["status"] == "confirmed"
    assert finding["payload_tier"] == 2
    assert finding["filter_profile"]["waf_blocked"] is True
    assert finding["negative_control"]["executed"] is False
    assert 0 < finding["bypass_attempts"] <= 24
    assert scanner.stats["bypass_confirmed"] == 1


def test_bypass_cap_and_disable(waf_lab, tmp_path):
    point = InjectionPoint(url=f"{waf_lab}/waf?q=test", param="q",
                           location="query",
                           base_params=[("q", "test")])
    capped = XssScanner(XssScanConfig(
        seeds=[f"{waf_lab}/waf?q=test"], out_dir=tmp_path, rate=0,
        dom_lane=False, post_forms=False, max_bypass_attempts=2),
        confirmer=_waf_confirmer)
    finding = capped.test_point(point)
    assert finding["status"] == "reflected"
    assert finding["bypass_attempts"] == 2

    disabled = XssScanner(XssScanConfig(
        seeds=[f"{waf_lab}/waf?q=test"], out_dir=tmp_path, rate=0,
        dom_lane=False, post_forms=False, bypass=False),
        confirmer=_waf_confirmer)
    finding = disabled.test_point(point)
    assert finding["status"] == "reflected"
    assert finding["bypass_attempts"] == 0
    assert finding["filter_profile"]["waf_blocked"] is True


# -- Phase 6/7/8: blind, postMessage, header/cookie -------------------

def test_blind_payloads_no_cookie_exfiltration():
    from lasr.xss_scan import blind_payloads
    for entry in blind_payloads("https://oob.example.com",
                                "lasrblind0123456789"):
        payload = entry["payload"]
        assert "lasrblind0123456789" in payload
        assert "document.cookie" not in payload
        assert "localStorage" not in payload
        assert "sessionStorage" not in payload


def test_blind_requires_oob():
    with pytest.raises(ValueError, match="--blind requires"):
        XssScanConfig(seeds=["http://127.0.0.1:9/"], blind=True)
    cfg = XssScanConfig(seeds=["http://127.0.0.1:9/"], blind=True,
                        oob_listen=0, oob_url="https://oob.example.com")
    assert cfg.blind and cfg.postmessage and not cfg.headers


def test_oob_listener_correlates(tmp_path):
    from lasr.xss_scan import OobListener
    state = tmp_path / "blind-state.jsonl"
    listener = OobListener(0, state)
    listener.start()
    try:
        url = (listener.base_url +
               "/lasrblindabc123?d=example.com&l=http://x/admin"
               "&t=Admin&r=")
        urllib.request.urlopen(url, timeout=5).read()
        record = listener.matched("lasrblindabc123")
        assert record and record["domain"] == "example.com"
        assert record["location"] == "http://x/admin"
        assert listener.matched("lasrblindnope") is None
    finally:
        listener.stop()
    assert "lasrblindabc123" in state.read_text()


def test_mine_message_listeners_and_shapes():
    from lasr.xss_scan import mine_message_listeners, postmessage_shapes
    vuln = ("window.addEventListener('message', e => {"
            " el.innerHTML = e.data; })")
    info = mine_message_listeners(vuln)
    assert info["listeners"] == 1 and info["sink_hint"]
    assert not info["origin_check"]
    safe = ("window.addEventListener('message', e => {"
            " if (e.origin !== 'https://ok.example') return;"
            " el.textContent = e.data; })")
    assert mine_message_listeners(safe)["origin_check"]
    shapes = postmessage_shapes("lasr0123456789ab")
    names = [s["shape"] for s in shapes]
    assert "string-html" in names and "object-html" in names
    assert all("lasr0123456789ab" in str(s["message"])
               for s in shapes)


def test_session_cookie_names_skipped():
    from lasr.xss_scan import _session_like_cookie
    assert _session_like_cookie("sessionid")
    assert _session_like_cookie("auth_token")
    assert not _session_like_cookie("lang")
    assert not _session_like_cookie("lasr_probe")


class _Phase678Lab:
    """Blind admin log + postMessage + header reflection lab."""

    def __init__(self):
        self.comments: list[str] = []
        self.header_log: list[str] = []
        lab = self

        class Handler(BaseHTTPRequestHandler):
            def _send(self, body: str) -> None:
                raw = body.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Set-Cookie", "sessionid=secret; Path=/")
                self.send_header("Set-Cookie", "lang=en; Path=/")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                path = urlsplit(self.path).path
                ua = self.headers.get("User-Agent", "")
                referer = self.headers.get("Referer", "")
                if referer:
                    lab.header_log.append(referer)
                if path == "/":
                    self._send(
                        "<html><body><h1>home</h1>"
                        f"<p>UA: {ua}</p>"
                        "<form method='post' action='/comment'>"
                        "<input name='comment'>"
                        "<input type='submit'></form>"
                        "<a href='/admin'>admin</a>"
                        "<a href='/pm'>pm</a>"
                        "<a href='/pm-safe'>pm-safe</a>"
                        "</body></html>")
                elif path == "/admin":
                    items = "".join(f"<div>{c}</div>"
                                    for c in lab.comments)
                    logs = "".join(f"<div>{r}</div>"
                                   for r in lab.header_log)
                    self._send(f"<html><body><h1>admin</h1>{items}"
                               f"{logs}</body></html>")
                elif path == "/pm":
                    self._send(
                        "<html><body><div id='out'></div><script>"
                        "window.addEventListener('message', e => {"
                        " const d = typeof e.data === 'string'"
                        "   ? e.data : (e.data.html || e.data.content"
                        "     || e.data.message || e.data.data || '');"
                        " document.getElementById('out').innerHTML = d;"
                        "});</script></body></html>")
                elif path == "/pm-safe":
                    self._send(
                        "<html><body><div id='out'></div><script>"
                        "window.addEventListener('message', e => {"
                        " if (e.origin !== location.origin) return;"
                        " document.getElementById('out').innerHTML ="
                        "   e.data;"
                        "});</script></body></html>")
                else:
                    self._send("<html><body>404</body></html>")

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode()
                params = parse_qs(body)
                if urlsplit(self.path).path == "/comment":
                    lab.comments.append(
                        (params.get("comment") or [""])[0])
                self._send("<html><body>thanks</body></html>")

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       daemon=True)

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()


class _Fake678Confirmer:
    """Simulates browser verdicts from lab state without Camoufox."""

    def __init__(self, lab: _Phase678Lab):
        self.lab = lab

    def __call__(self, url, nonce, reset_url=None, wait_ms=750,
                 advance_clicks=0):
        # Stored header render: payload in header log executes.
        executed = any(nonce in entry for entry in self.lab.header_log)
        return {"executed": executed,
                "signals": {"dialog": executed},
                "screenshot": None, "evidence_sha256": None,
                "error": None}

    def header_probe(self, url, headers, nonce, wait_ms=750):
        value = " ".join(headers.values())
        executed = nonce in value and "<" in value
        return {"executed": executed,
                "signals": {"dialog": executed},
                "screenshot": None, "evidence_sha256": None,
                "error": None}

    def postmessage_probe(self, url, message, nonce, wait_ms=1200):
        executed = url.endswith("/pm") and nonce in str(message)
        return {"executed": executed,
                "signals": {"dialog": executed, "console": executed},
                "screenshot": None, "evidence_sha256": None,
                "error": None}


def test_phase678_lanes_fake_browser(tmp_path):
    with _Phase678Lab() as lab:
        config = XssScanConfig(
            seeds=[lab.base + "/"], out_dir=tmp_path, rate=0,
            dom_lane=False, postmessage=True, headers=True,
            blind=True, oob_listen=1, blind_wait=2.0,
            max_blind_plants=3, max_header_points=12,
            max_postmessage_points=4)
        # oob_listen port is replaced by an ephemeral listener via
        # config override below (port 1 would need privileges).
        config.oob_listen = 0
        config.oob_url = ""
        scanner = XssScanner(config, confirmer=_Fake678Confirmer(lab))
        # Blind listener on ephemeral port.
        from lasr.xss_scan import OobListener
        listener = OobListener(0, tmp_path / "blind-state.jsonl")
        listener.start()
        scanner._oob_listener = listener
        config.oob_url = listener.base_url
        orig_run_blind = scanner.run_blind_lane

        def run_blind(post_points):
            # Victim admin visit happens during the wait window:
            # simulate by fetching callback payloads from comments.
            import re as _re

            def victim():
                import time as _time
                _time.sleep(0.3)
                for comment in list(lab.comments):
                    for url in _re.findall(
                            r"http://127\.0\.0\.1:\d+/lasrblind\w+",
                            comment):
                        try:
                            urllib.request.urlopen(
                                url + "?d=127.0.0.1&l=" + lab.base +
                                "/admin&t=admin&r=", timeout=5).read()
                        except Exception:
                            pass

            threading.Thread(target=victim, daemon=True).start()
            return orig_run_blind(post_points)

        scanner.run_blind_lane = run_blind
        # Prevent run_blind_lane from replacing our listener: it only
        # starts one when oob_listen is set (it is 0 now).
        report = scanner.run()
        listener.stop()
        types = {f["type"] for f in report["confirmed"]}
        assert "postmessage" in types, report["confirmed"]
        assert "header" in types or "header-stored" in types
        assert "blind" in types, report["blind_plants"]
        assert report["stats"]["blind_confirmed"] >= 1
        # Session cookie never probed.
        probed = {f["parameter"] for f in
                  report["confirmed"] + report["reflected"]}
        assert "Cookie:sessionid" not in probed
