"""Tests for the XSS ground-truth eval module (lasr.xss_eval).

The real scanner is never run here: scoring uses fake reports and
run_eval uses a fake runner. The target server is exercised over
real local HTTP.
"""
from __future__ import annotations

import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.xss_eval import (
    CASES,
    EvalTarget,
    VictimSimulator,
    case_by_id,
    cases_for_tier,
    compare_evals,
    compare_exit_code,
    finding_matches_case,
    juice_shop_case,
    main,
    render_eval_markdown,
    run_eval,
    scanner_config_kwargs,
    score_report,
    write_eval_reports,
)


@pytest.fixture()
def target():
    with EvalTarget() as server:
        yield server


def fetch(url, data=None, headers=None, method=None):
    request = urllib.request.Request(
        url, data=data, headers=headers or {}, method=method)
    with urllib.request.urlopen(request, timeout=5) as response:
        return (response.status, dict(response.headers),
                response.read().decode("utf-8", errors="replace"))


def post_form(url, fields):
    from urllib.parse import urlencode
    return fetch(url, data=urlencode(fields).encode(), headers={
        "Content-Type": "application/x-www-form-urlencoded"})


def post_json(url, payload):
    return fetch(url, data=json.dumps(payload).encode(), headers={
        "Content-Type": "application/json"})


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

def test_case_registry_shape():
    ids = [case.id for case in CASES]
    assert len(ids) == len(set(ids))
    core = cases_for_tier("core")
    hard = cases_for_tier("hard")
    assert 18 <= len(core) <= 24
    assert len(hard) >= 2
    assert sum(1 for c in core if c.expected) >= 12
    assert sum(1 for c in core if not c.expected) >= 5
    for case in CASES:
        assert case.match.paths
        assert case.seed_path
    assert case_by_id("blind-admin").discovery == "assisted-victim"
    assert case_by_id("hard-encode-angle").expected is False
    assert case_by_id("hard-keyword-removal").expected is True


def test_juice_shop_case_is_external():
    case = juice_shop_case("http://127.0.0.1:3000")
    assert case.tier == "external"
    assert case.expected is True
    assert case not in CASES


# ---------------------------------------------------------------------------
# Scoring with fake reports
# ---------------------------------------------------------------------------

def _finding(url, parameter, type_=None, location="query",
             status="confirmed"):
    finding = {"url": url, "parameter": parameter,
               "location": location, "status": status,
               "payload_name": "fake"}
    if type_:
        finding["type"] = type_
    return finding


def _fake_report():
    return {
        "confirmed": [
            _finding("http://127.0.0.1/reflect/html", "q"),
            _finding("http://127.0.0.1/guestbook", "comment",
                     "stored", "stored"),
            # False positive on a paired negative.
            _finding("http://127.0.0.1/reflect/escaped", "q"),
            # Matches no case at all.
            _finding("http://127.0.0.1/nowhere", "x"),
            # Hard tier detection.
            _finding("http://127.0.0.1/hard/keyword", "q"),
        ],
        "suspect": [
            # Suspect on a positive case is not a detection.
            _finding("http://127.0.0.1/reflect/script", "q",
                     status="suspect"),
        ],
        "reflected": [
            _finding("http://127.0.0.1/hard/encoded", "q",
                     status="reflected"),
        ],
        "stats": {"requests": 123, "browser_confirms": 45,
                  "browser_navigations": 67},
    }


def test_scoring_outcomes_and_metrics():
    result = score_report(_fake_report(), duration_seconds=9.5)
    rows = {row["id"]: row for row in result["cases"]}
    assert rows["reflected-html"]["outcome"] == "TP"
    assert rows["stored-guestbook"]["outcome"] == "TP"
    assert rows["reflected-escaped"]["outcome"] == "FP"
    assert rows["reflected-script"]["outcome"] == "FN"
    assert rows["reflected-script"]["suspect"] == 1
    assert rows["dom-textcontent"]["outcome"] == "TN"
    assert rows["hard-keyword-removal"]["outcome"] == "TP"
    assert rows["hard-encode-angle"]["outcome"] == "TN"
    assert rows["hard-encode-angle"]["reflected"] == 1

    core = result["core"]
    assert core["tp"] == 2
    assert core["fp"] == 1
    assert core["unmatched_confirmed"] == 1
    # Precision charges FP plus unmatched: 2 / (2 + 1 + 1).
    assert core["precision"] == pytest.approx(0.5)
    core_positives = sum(1 for c in cases_for_tier("core")
                         if c.expected)
    assert core["recall"] == pytest.approx(2 / core_positives)
    assert core["f1"] is not None
    # Hard tier is separate and not charged the unmatched finding.
    assert result["hard"]["tp"] == 1
    assert result["hard"]["unmatched_confirmed"] == 0
    assert result["false_confirmed_count"] == 1
    assert result["duration_seconds"] == 9.5
    assert result["requests"] == 123
    assert result["browser_confirms"] == 45
    json.dumps(result)  # report must stay JSON serializable


def test_scoring_empty_report():
    result = score_report({"confirmed": [], "suspect": [],
                           "reflected": [], "stats": {}})
    assert result["core"]["tp"] == 0
    assert result["core"]["precision"] is None
    assert result["core"]["recall"] == 0.0
    assert result["false_confirmed_count"] == 0


def test_match_rules_for_future_lanes():
    graphql = case_by_id("graphql-stored")
    assert finding_matches_case(
        _finding("http://h/graphql", "content", "graphql",
                 "graphql"), graphql)
    assert finding_matches_case(
        _finding("http://h/graphql", "content", "stored",
                 "stored"), graphql)
    # The GraphQL lane reports dotted field paths.
    assert finding_matches_case(
        _finding("http://h/graphql", "createPost.content",
                 "stored-graphql", "stored-graphql"), graphql)
    assert not finding_matches_case(
        _finding("http://h/graphql", "other", "graphql",
                 "graphql"), graphql)

    upload = case_by_id("upload-svg")
    assert finding_matches_case(
        _finding("http://h/uploads/evil.svg", "file", "upload-svg",
                 "upload"), upload)
    assert finding_matches_case(
        _finding("http://h/upload", "file", "upload", "upload"),
        upload)

    dom = case_by_id("dom-fragment-innerhtml")
    assert finding_matches_case(
        {**_finding("http://h/#/search", "q", "dom", "dom-fragment-query"),
         "route": "search"}, dom)
    assert not finding_matches_case(
        {**_finding("http://h/#/profile", "q", "dom",
                    "dom-fragment-query"), "route": "profile"}, dom)

    # Segment boundary: guestbook must not match guestbook-safe.
    stored = case_by_id("stored-guestbook")
    assert not finding_matches_case(
        _finding("http://h/guestbook-safe", "comment", "stored",
                 "stored"), stored)


def test_regression_detection_and_exit_code():
    baseline = score_report(_fake_report())
    worse = json.loads(json.dumps(_fake_report()))
    # Lose the guestbook TP and false-confirm the DOM negative.
    worse["confirmed"] = [
        f for f in worse["confirmed"]
        if "/guestbook" not in f["url"]]
    worse["confirmed"].append(
        {**_finding("http://127.0.0.1/", "name", "dom",
                    "dom-fragment-query"), "route": "profile"})
    current = score_report(worse)
    comparison = compare_evals(current, baseline)
    flips = {(f["id"], f["from"], f["to"], f["kind"])
             for f in comparison["flips"]}
    assert ("stored-guestbook", "TP", "FN", "regression") in flips
    assert ("dom-textcontent", "TN", "FP", "regression") in flips
    assert comparison["regression_count"] == 2
    assert compare_exit_code(comparison) == 1
    assert compare_exit_code(current, baseline) == 1
    # Reverse direction is improvement only.
    assert compare_exit_code(baseline, current) == 0
    assert compare_exit_code(baseline, baseline) == 0


def test_report_rendering_and_writing(tmp_path):
    result = score_report(_fake_report(), duration_seconds=1.0)
    result["generated_at"] = "2026-12-26T00:00:00+00:00"
    result["scanner_report"] = {"big": True}
    markdown = render_eval_markdown(result)
    assert "| reflected-html | core |" in markdown
    assert "precision=" in markdown
    assert "False confirmed" in markdown
    assert chr(0x2014) not in markdown
    json_path, md_path = write_eval_reports(result, tmp_path)
    written = json.loads(json_path.read_text())
    assert "scanner_report" not in written
    assert written["core"]["tp"] == 2
    assert md_path.read_text() == markdown


def test_main_compare_exit_code(tmp_path, capsys):
    baseline = score_report(_fake_report())
    current = score_report({"confirmed": [], "suspect": [],
                            "reflected": [], "stats": {}})
    base_path = tmp_path / "base.json"
    cur_path = tmp_path / "cur.json"
    base_path.write_text(json.dumps(baseline))
    cur_path.write_text(json.dumps(current))
    assert main(["--compare", str(cur_path), str(base_path)]) == 1
    assert main(["--compare", str(base_path), str(base_path)]) == 0
    assert main(["--list-cases"]) == 0
    assert "reflected-html" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Config builder and runner injection
# ---------------------------------------------------------------------------

def test_scanner_config_kwargs_enable_lanes():
    kwargs = scanner_config_kwargs("http://127.0.0.1:9999",
                                   oob_port=45678)
    assert kwargs["seeds"] == ["http://127.0.0.1:9999/"]
    assert kwargs["scope_hosts"] == ["127.0.0.1"]
    for flag in ("stored", "api_stored", "blind", "headers",
                 "postmessage", "dom_lane", "post_forms", "bypass"):
        assert kwargs[flag] is True, flag
    assert kwargs["oob_listen"] == 45678
    assert kwargs["max_stored_plants"] >= 100
    assert kwargs["max_blind_plants"] >= 24
    assert kwargs["max_header_points"] >= 54
    # Every kwarg must be accepted by the real config dataclass.
    from lasr.xss_scan import XssScanConfig
    config = XssScanConfig(**kwargs)
    assert config.blind and config.oob_listen == 45678


def test_run_eval_with_fake_runner_and_victim_hook():
    seen_kwargs = []
    visits = []

    def runner(kwargs):
        seen_kwargs.append(kwargs)
        time.sleep(0.05)
        return _fake_report()

    result = run_eval(runner, victim_hook=visits.append,
                      victim_interval=0.01, blind_wait=1.0)
    assert seen_kwargs[0]["seeds"][0].startswith("http://127.0.0.1:")
    assert seen_kwargs[0]["blind"] is True
    assert visits and visits[0].endswith("/admin/blind")
    assert result["victim"]["hook"] == "custom"
    assert result["core"]["tp"] == 2
    assert result["duration_seconds"] >= 0.05
    assert "scanner_report" in result


def test_run_eval_juice_shop_scored_separately():
    calls = []

    def runner(kwargs):
        calls.append(kwargs)
        if kwargs["seeds"][0].startswith("http://127.0.0.1:3000"):
            return {
                "confirmed": [
                    {**_finding("http://127.0.0.1:3000/#/search",
                                "q", "dom", "dom-fragment-query"),
                     "route": "search"}],
                "suspect": [], "reflected": [],
                "stats": {"requests": 10, "browser_confirms": 3},
            }
        return {"confirmed": [], "suspect": [], "reflected": [],
                "stats": {}}

    result = run_eval(runner, victim_interval=0.01,
                      juice_shop_url="http://127.0.0.1:3000")
    assert len(calls) == 2
    assert calls[1]["stored"] is False
    assert calls[1]["blind"] is False
    external_rows = result["external"]["cases"]
    assert external_rows[0]["id"] == "juice-shop-dom-search"
    assert external_rows[0]["outcome"] == "TP"
    # External detection never leaks into core metrics.
    assert result["core"]["tp"] == 0
    markdown = render_eval_markdown(result)
    assert "juice-shop-dom-search" in markdown


# ---------------------------------------------------------------------------
# Target server smoke
# ---------------------------------------------------------------------------

def test_target_index_links_and_spa(target):
    status, _headers, body = fetch(target.base_url + "/")
    assert status == 200
    for href in ("/header/ua", "/blind/report", "/reflect/html?q=hello",
                 "/guestbook", "/graphql", "/upload",
                 "/#/search?q=hello", "/#/profile?name=hello"):
        assert f'href="{href}"' in body, href
    assert "innerHTML" in body
    assert "textContent" in body
    assert "graphql-posts" in body  # seed renders GraphQL posts
    assert "/admin/blind" not in body  # blind render stays unlinked


def test_target_reflected_contexts(target):
    payload = "<svg onload=alert(1)>"
    from urllib.parse import quote
    encoded = quote(payload, safe="")
    _s, _h, body = fetch(
        f"{target.base_url}/reflect/html?q={encoded}")
    assert payload in body
    _s, _h, body = fetch(
        f"{target.base_url}/reflect/attr-dq?q={quote(chr(34) + payload, safe='')}")
    assert f'value=""{payload}">' in body
    _s, _h, body = fetch(
        f"{target.base_url}/reflect/attr-sq?q={quote(chr(39) + payload, safe='')}")
    assert f"value=''{payload}'>" in body
    _s, _h, body = fetch(
        f"{target.base_url}/reflect/script?q={encoded}")
    assert f'var q = "{payload}";' in body
    _s, _h, body = fetch(
        f"{target.base_url}/reflect/textarea?q={encoded}")
    assert f"<textarea>{payload}</textarea>" in body
    _s, _h, body = fetch(
        f"{target.base_url}/reflect/escaped?q={encoded}")
    assert payload not in body
    assert "&lt;svg" in body


def test_target_hard_tier(target):
    from urllib.parse import quote
    tier1 = quote("<svg onload=alert(1)>", safe="")
    _s, _h, body = fetch(f"{target.base_url}/hard/keyword?q={tier1}")
    assert "<svg" not in body and "onload" not in body
    # Case mixing survives the case-sensitive removal.
    mixed = quote("<SvG OnLoAd=alert(1)>", safe="")
    _s, _h, body = fetch(f"{target.base_url}/hard/keyword?q={mixed}")
    assert "<SvG OnLoAd=" in body
    _s, headers, body = fetch(f"{target.base_url}/hard/csp?q={tier1}")
    assert "<svg onload=" in body
    assert "script-src 'none'" in headers["Content-Security-Policy"]
    _s, _h, body = fetch(f"{target.base_url}/hard/encoded?q={tier1}")
    assert "<svg" not in body and "&lt;svg" in body


def test_target_forms_and_stored(target):
    _s, _h, body = fetch(target.base_url + "/form/search")
    assert 'action="/form/results"' in body
    assert 'name="query"' in body
    _s, _h, body = fetch(
        target.base_url + "/form/results?query=%3Csvg%3E")
    assert "results for <svg>" in body

    _s, _h, body = post_form(target.base_url + "/post/echo",
                             {"message": "<svg onload=x>"})
    assert "you said <svg onload=x>" in body

    marker = "storedmarker123"
    _s, _h, body = post_form(target.base_url + "/guestbook",
                             {"comment": f"<svg onload=x>{marker}"})
    assert marker not in body  # thanks page: no POST reflection
    _s, _h, body = fetch(target.base_url + "/guestbook")
    assert f"<svg onload=x>{marker}" in body

    post_form(target.base_url + "/guestbook-safe",
              {"comment": f"<svg onload=x>{marker}"})
    _s, _h, body = fetch(target.base_url + "/guestbook-safe")
    assert "<svg onload=x>" not in body
    assert "&lt;svg" in body and marker in body


def test_target_blind_and_victim(target):
    hits = []

    class Listener(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    listener = ThreadingHTTPServer(("127.0.0.1", 0), Listener)
    thread = threading.Thread(target=listener.serve_forever,
                              daemon=True)
    thread.start()
    try:
        port = listener.server_address[1]
        payload = (f'<img src=x onerror="var i=new Image();'
                   f"i.src='http://127.0.0.1:{port}/nonce123';\">")
        post_form(target.base_url + "/blind/report",
                  {"message": payload})
        post_form(target.base_url + "/blind/report",
                  {"message": "lasr benign controlnonce"})
        _s, _h, body = fetch(target.admin_url)
        assert payload in body
        victim = VictimSimulator()
        assert victim.visit(target.admin_url) == 1
        assert hits == ["/nonce123"]
        # Second visit does not refire the same callback.
        assert victim.visit(target.admin_url) == 0
        assert hits == ["/nonce123"]
    finally:
        listener.shutdown()
        listener.server_close()


def test_victim_ignores_escaped_markup():
    escaped = ("<div>&lt;img src=x onerror=&quot;"
               "i.src='http://127.0.0.1:9/nonce'&quot;&gt;</div>")
    assert VictimSimulator.callback_urls(escaped) == []
    raw = ("<div><img src=x onerror=\""
           "i.src='http://127.0.0.1:9/nonce';\"></div>")
    assert VictimSimulator.callback_urls(raw) == [
        "http://127.0.0.1:9/nonce"]


def test_target_api_and_openapi(target):
    status, _h, body = post_json(
        target.base_url + "/api/comments",
        {"comment": "<svg onload=x>apimarker"})
    assert status == 201
    created = json.loads(body)
    _s, _h, body = fetch(target.base_url + "/api/comments")
    assert "<svg onload=x>apimarker" in body
    fetch(f"{target.base_url}/api/comments/{created['id']}",
          method="DELETE")
    _s, _h, body = fetch(target.base_url + "/api/comments")
    assert "apimarker" not in body

    post_json(target.base_url + "/api/notes",
              {"note": "<svg onload=x>notemarker"})
    _s, _h, body = fetch(target.base_url + "/api/notes")
    assert "<svg" not in body
    assert "notemarker" in body

    _s, _h, body = fetch(target.base_url + "/openapi.json")
    doc = json.loads(body)
    assert "/api/comments" in doc["paths"]
    assert "/api/notes" in doc["paths"]
    schema = (doc["paths"]["/api/comments"]["post"]["requestBody"]
              ["content"]["application/json"]["schema"])
    assert schema["properties"]["comment"]["type"] == "string"


def test_target_graphql(target):
    status, _h, body = post_json(target.base_url + "/graphql", {
        "query": "{ __schema { queryType { name } "
                 "mutationType { name } types { name } } }"})
    assert status == 200
    schema = json.loads(body)["data"]["__schema"]
    assert schema["queryType"]["name"] == "Query"
    assert schema["mutationType"]["name"] == "Mutation"
    mutation = next(t for t in schema["types"]
                    if t["name"] == "Mutation")
    create = next(f for f in mutation["fields"]
                  if f["name"] == "createPost")
    assert create["args"][0]["name"] == "content"
    assert create["args"][0]["type"]["kind"] == "NON_NULL"

    marker = "gqlmarker123"
    _s, _h, body = post_json(target.base_url + "/graphql", {
        "query": "mutation($content: String!) "
                 "{ createPost(content: $content) { id content } }",
        "variables": {"content": f"<svg onload=x>{marker}"}})
    assert json.loads(body)["data"]["createPost"]["content"] \
        .endswith(marker)
    # Inline literal form also works.
    _s, _h, body = post_json(target.base_url + "/graphql", {
        "query": 'mutation { createPost(content: "inlinepost") '
                 "{ id } }"})
    assert json.loads(body)["data"]["createPost"]["id"]

    _s, _h, body = post_json(target.base_url + "/graphql",
                             {"query": "{ posts { id content } }"})
    assert marker in body
    _s, _h, body = fetch(target.base_url + "/graphql/posts")
    assert f"<svg onload=x>{marker}" in body
    _s, _h, body = fetch(target.base_url + "/graphql")
    assert "/graphql/posts" in body


def test_target_upload_svg(target):
    _s, _h, body = fetch(target.base_url + "/upload")
    assert 'enctype="multipart/form-data"' in body
    assert 'type="file" name="file"' in body

    svg = ('<svg xmlns="http://www.w3.org/2000/svg" '
           'onload="alert(1)"></svg>')
    boundary = "----lasrevalboundary"
    payload = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="file"; '
        'filename="evil.svg"\r\n'
        "Content-Type: image/svg+xml\r\n\r\n"
        f"{svg}\r\n--{boundary}--\r\n").encode()
    status, _h, body = fetch(
        target.base_url + "/upload", data=payload, headers={
            "Content-Type":
                f"multipart/form-data; boundary={boundary}"})
    assert status == 200
    assert "/uploads/evil.svg" in body

    status, headers, body = fetch(
        target.base_url + "/uploads/evil.svg")
    assert status == 200
    assert headers["Content-Type"] == "image/svg+xml"
    assert headers["Content-Disposition"].startswith("inline")
    assert "Content-Security-Policy" not in headers
    assert body == svg

    _s, _h, body = fetch(target.base_url + "/uploads")
    assert "/uploads/evil.svg" in body


def test_target_postmessage_and_header(target):
    _s, _h, body = fetch(target.base_url + "/postmessage/vuln")
    assert "addEventListener('message'" in body
    assert "innerHTML" in body
    assert "e.origin" not in body
    _s, _h, body = fetch(target.base_url + "/postmessage/safe")
    assert "e.origin !== window.location.origin" in body

    ua = "<svg onload=x>agent"
    _s, _h, body = fetch(target.base_url + "/header/ua",
                         headers={"User-Agent": ua})
    assert ua in body
    _s, _h, body = fetch(target.base_url + "/header/ua-escaped",
                         headers={"User-Agent": ua})
    assert ua not in body
    assert "&lt;svg" in body
