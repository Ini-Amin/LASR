"""Tests for the multipart / SVG upload XSS lane (xss_upload).

The lab is a stdlib HTTP server: multipart upload form, files stored
and served inline (image/svg+xml for .svg), a gallery page embedding
uploads with <object>, and a delete endpoint. The fake confirmer
simulates browser execution by checking the served document for the
nonce in an executable construct; real Camoufox confirmation is
exercised separately against the same lab shape.
"""
from __future__ import annotations

import json
import re
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from lasr.browser import xss_canary_js
from lasr.xss_scan import FetchResult, PostForm
from lasr.xss_upload import (
    MAX_UPLOAD_BYTES,
    UploadLaneConfig,
    UploadXssLane,
    benign_svg,
    build_multipart,
    build_upload_fields,
    discover_upload_forms,
    extract_uploaded_urls,
    find_delete_actions,
    html_payload,
    svg_payloads,
    upload_attempts,
    validate_upload_filename,
)

NONCE = "lasr0123456789ab"


# --------------------------------------------------------------------------
# Unit: filenames, payloads, multipart builder
# --------------------------------------------------------------------------

@pytest.mark.parametrize("name", [
    "probe.svg", "probe.SVG", "probe.html", "probe.txt",
    "probe.svg.txt", "probe.txt.svg", "lasr-abc_123.svg",
])
def test_validate_upload_filename_accepts(name):
    assert validate_upload_filename(name) == name


@pytest.mark.parametrize("name", [
    "probe.php", "probe.svg.php", "probe.php.svg", "probe.jsp",
    "probe.aspx", "probe.sh", "probe.shtml", "probe.xhtml",
    "../probe.svg", "a/probe.svg", ".probe.svg", "probe.svg ",
    'probe".svg', "probe", "probe.svg.txt.html", "probe.png",
    "probe.html.php5", "",
])
def test_validate_upload_filename_rejects(name):
    with pytest.raises(ValueError):
        validate_upload_filename(name)


def test_svg_payload_variants_embed_canary():
    entries = svg_payloads(NONCE)
    assert [e["name"] for e in entries] == [
        "svg-script", "svg-onload", "svg-animate-onbegin",
        "svg-foreignobject", "svg-a-xlink"]
    for entry in entries:
        assert xss_canary_js(NONCE) in entry["body"]
        assert entry["body"].startswith("<svg")
    bodies = {e["name"]: e["body"] for e in entries}
    assert "<script>" in bodies["svg-script"]
    assert 'onload="' in bodies["svg-onload"]
    assert 'onbegin="' in bodies["svg-animate-onbegin"]
    assert "<foreignObject" in bodies["svg-foreignobject"]
    assert "xlink:href=\"javascript:" in bodies["svg-a-xlink"]
    assert xss_canary_js(NONCE) in html_payload(NONCE)["body"]


def test_benign_svg_has_no_executable_construct():
    body = benign_svg("lasrbenign1234")
    assert "lasrbenign1234" in body
    for token in ("<script", "onload", "onerror", "onbegin",
                  "javascript:"):
        assert token not in body
    with pytest.raises(ValueError):
        benign_svg('x"><script>')


def test_upload_attempts_matrix_fresh_nonces_and_safe_names():
    counter = iter(range(100))
    variants = upload_attempts(
        lambda: f"lasr{next(counter):012d}")
    assert len(variants) == 12
    assert len({v.nonce for v in variants}) == 12
    assert len({v.filename for v in variants}) == 12
    for variant in variants:
        validate_upload_filename(variant.filename)
        assert len(variant.body) <= MAX_UPLOAD_BYTES
        assert variant.nonce.encode() in variant.body
    by_name = {v.name: v for v in variants}
    assert by_name["svg-script"].filename.endswith(".svg")
    assert by_name["svg-script"].content_type == "image/svg+xml"
    assert by_name["html-script"].filename.endswith(".html")
    assert by_name["html-script"].content_type == "text/html"
    assert any(v.filename.endswith(".SVG") for v in variants)
    assert any(v.filename.endswith(".svg.txt") for v in variants)
    assert any(v.filename.endswith(".txt")
               and v.content_type == "image/svg+xml" for v in variants)
    assert any(v.filename.endswith(".svg")
               and v.content_type == "text/html" for v in variants)
    assert any(v.content_type == "application/octet-stream"
               for v in variants)
    assert by_name["svg-a-xlink"].requires_click is True
    assert all(not v.requires_click for v in variants
               if v.name != "svg-a-xlink")
    no_html = upload_attempts(lambda: NONCE, include_html=False)
    assert all(v.kind == "svg" for v in no_html)


def test_build_multipart_structure_and_guards():
    body, header = build_multipart(
        [("csrf", "tok123"), ("title", "lasrtest")],
        "avatar", "probe.svg", "image/svg+xml",
        b"<svg>hi</svg>", boundary="----lasrtest")
    assert header == "multipart/form-data; boundary=----lasrtest"
    text = body.decode()
    assert 'name="csrf"\r\n\r\ntok123\r\n' in text
    assert 'name="avatar"; filename="probe.svg"' in text
    assert "Content-Type: image/svg+xml\r\n\r\n<svg>hi</svg>\r\n" in text
    assert text.endswith("------lasrtest--\r\n")

    fields_only, _ = build_multipart([("id", "7")], boundary="B")
    assert b'name="id"' in fields_only and b"filename" not in fields_only

    with pytest.raises(ValueError):
        build_multipart([], "f", "shell.php", "image/svg+xml", b"x")
    with pytest.raises(ValueError):
        build_multipart([], "f", "probe.svg", "application/x-php", b"x")
    with pytest.raises(ValueError):
        build_multipart([], "f", "probe.svg", "image/svg+xml",
                        b"x" * (MAX_UPLOAD_BYTES + 1))
    with pytest.raises(ValueError):
        build_multipart([('bad"name', "v")])
    with pytest.raises(ValueError):
        build_multipart([], "f", "probe.svg", "image/svg+xml",
                        b"has B inside", boundary="B")


# --------------------------------------------------------------------------
# Unit: discovery, extraction, delete discovery
# --------------------------------------------------------------------------

def _form(action="http://h.test/upload", enctype="multipart/form-data",
          fields=None, page="http://h.test/profile"):
    return PostForm(page_url=page, action=action,
                    fields=fields or [("avatar", "", "file"),
                                      ("csrf", "tok", "hidden"),
                                      ("title", "", "text")],
                    enctype=enctype)


def test_discover_upload_forms():
    forms = [
        _form(),
        _form(action="http://h.test/search",
              enctype="application/x-www-form-urlencoded",
              fields=[("q", "", "text")]),
        _form(action="http://h.test/plain",
              fields=[("title", "", "text")]),
        _form(action="http://h.test/login",
              fields=[("avatar", "", "file"),
                      ("pw", "", "password")]),
        _form(action="http://h.test/delete-account",
              fields=[("avatar", "", "file")]),
        _form(action="http://h.test/two",
              fields=[("a", "", "file"), ("b", "", "file")]),
    ]
    found = discover_upload_forms(forms)
    assert [(f.action, f.file_field) for f in found] == [
        ("http://h.test/upload", "avatar"),
        ("http://h.test/two", "a"),
        ("http://h.test/two", "b"),
    ]
    fields = build_upload_fields(found[0])
    assert fields == [("csrf", "tok"), ("title", "lasrtest")]


def _response(body, final="http://h.test/upload", headers=None,
              status=200, content_type="text/html"):
    return FetchResult(url=final, status=status, body=body,
                       content_type=content_type, final_url=final,
                       headers=headers or {})


def test_extract_uploaded_urls_ranking_and_scope():
    body = ('<a href="/gallery">gallery</a>'
            '<a href="/files/lasr0123456789ab.svg">file</a>'
            '<a href="/delete?name=lasr0123456789ab.svg">delete</a>'
            '<a href="http://evil.test/files/x.svg">evil</a>')
    urls = extract_uploaded_urls(
        _response(body), filename="lasr0123456789ab.svg", nonce=NONCE)
    assert urls[0] == "http://h.test/files/lasr0123456789ab.svg"
    assert "http://h.test/gallery" in urls
    assert all("evil.test" not in url for url in urls)
    assert urls[-1].endswith("/delete?name=lasr0123456789ab.svg")

    json_body = json.dumps({"data": {"url": "/media/renamed.svg"}})
    assert extract_uploaded_urls(_response(json_body))[0] == \
        "http://h.test/media/renamed.svg"

    location = _response("", headers={"location": "/files/a.svg"})
    assert extract_uploaded_urls(location)[0] == \
        "http://h.test/files/a.svg"


def test_find_delete_actions_requires_our_token_nearby():
    body = (
        '<div>other.svg <a href="/delete?name=other.svg">x</a></div>'
        + "<p>filler</p>" * 60
        + '<div>lasr0123456789ab.svg '
          '<a href="/delete?name=lasr0123456789ab.svg">delete</a></div>'
        '<form method="post" action="/remove">'
        '<input type="hidden" name="csrf" value="tok">'
        '<input type="hidden" name="file" '
        'value="lasr0123456789ab.svg"></form>')
    actions = find_delete_actions(body, "http://h.test/gallery",
                                  [NONCE, "lasr0123456789ab.svg"])
    urls = [(a["method"], a["url"]) for a in actions]
    assert ("GET", "http://h.test/delete?name=lasr0123456789ab.svg") \
        in urls
    assert all("other.svg" not in url for _m, url in urls)
    post = next(a for a in actions if a["method"] == "POST")
    assert ("csrf", "tok") in post["fields"]


def test_find_delete_actions_prefers_exact_file_on_gallery():
    # Neighbouring gallery items sit inside each other's token
    # window; the action naming our file must rank first.
    body = (
        '<div>lasrbenign1234.svg '
        '<a href="/delete?name=lasrbenign1234.svg">delete</a></div>'
        '<div>lasr0123456789ab.svg '
        '<a href="/delete?name=lasr0123456789ab.svg">delete</a></div>')
    actions = find_delete_actions(body, "http://h.test/gallery",
                                  [NONCE, "lasr0123456789ab.svg"])
    assert actions[0]["url"].endswith("name=lasr0123456789ab.svg")


# --------------------------------------------------------------------------
# Lab server
# --------------------------------------------------------------------------

class _LabHandler(BaseHTTPRequestHandler):
    files: dict[str, bytes] = {}
    declared: dict[str, str] = {}
    mode: str = "normal"  # normal | reject-script | no-delete | reject-all
    identify_headers: list[str] = []

    def log_message(self, *args):  # silence
        pass

    def _send(self, status, body, content_type="text/html",
              extra=None):
        raw = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)
        self.identify_headers.append(
            self.headers.get("X-Bug-Bounty", ""))

    def do_GET(self):  # noqa: N802
        parts = urlsplit(self.path)
        if parts.path == "/":
            self._send(200,
                       '<form method="post" action="/upload" '
                       'enctype="multipart/form-data">'
                       '<input type="hidden" name="csrf" value="tok">'
                       '<input type="text" name="title">'
                       '<input type="file" name="avatar">'
                       '<input type="submit" value="Upload"></form>'
                       '<a href="/gallery">gallery</a>')
        elif parts.path == "/gallery":
            items = "".join(
                f'<div>{name} <object data="/files/{name}">'
                f'</object> '
                + ("" if self.mode == "no-delete" else
                   f'<a href="/delete?name={name}">delete</a>')
                + "</div>"
                for name in sorted(self.files))
            self._send(200, f"<h1>gallery</h1>{items}")
        elif parts.path.startswith("/files/"):
            name = unquote(parts.path[len("/files/"):])
            if name not in self.files:
                self._send(404, "not found", "text/plain")
                return
            lowered = name.lower()
            if lowered.endswith(".svg"):
                ctype = "image/svg+xml"
            elif lowered.endswith(".html"):
                ctype = "text/html"
            else:
                ctype = "text/plain"
            self._send(200, self.files[name], ctype,
                       {"Content-Disposition": "inline"})
        elif parts.path == "/delete":
            name = parse_qs(parts.query).get("name", [""])[0]
            self.files.pop(name, None)
            self._send(303, "", extra={"Location": "/gallery"})
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self):  # noqa: N802
        parts = urlsplit(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        if parts.path not in ("/upload", "/upload-json"):
            self._send(404, "not found", "text/plain")
            return
        if self.mode == "reject-all":
            self._send(400, "uploads disabled")
            return
        boundary = self.headers.get_content_type() and \
            self.headers.get_param("boundary")
        filename = declared = None
        content = b""
        for chunk in raw.split(b"--" + str(boundary).encode()):
            if b'filename="' not in chunk:
                continue
            head, _, payload = chunk.partition(b"\r\n\r\n")
            match = re.search(rb'filename="([^"]+)"', head)
            filename = match.group(1).decode() if match else None
            ctype = re.search(rb"Content-Type:\s*([^\r\n]+)", head)
            declared = ctype.group(1).decode() if ctype else ""
            content = payload.rstrip(b"\r\n")
            if content.endswith(b"--"):
                content = content[:-2].rstrip(b"\r\n")
        if not filename or filename.lower().endswith(
                (".php", ".jsp", ".aspx", ".sh")):
            self._send(400, "bad file")
            return
        if self.mode == "reject-script" and b"<script" in content:
            self._send(400, "script blocked")
            return
        self.files[filename] = content
        self.declared[filename] = declared or ""
        if parts.path == "/upload-json":
            self._send(200, json.dumps(
                {"data": {"url": f"/files/{filename}"}}),
                "application/json")
            return
        delete = "" if self.mode == "no-delete" else \
            f'<a href="/delete?name={filename}">delete</a>'
        self._send(200,
                   f'<p>uploaded {filename}</p>'
                   f'<a href="/files/{filename}">view</a> '
                   f'<a href="/gallery">gallery</a> {delete}')


@pytest.fixture()
def lab():
    _LabHandler.files = {}
    _LabHandler.declared = {}
    _LabHandler.mode = "normal"
    _LabHandler.identify_headers = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    yield base
    server.shutdown()


def _adapter(calls):
    def request(method, url, body=None, content_type=None,
                identity=None):
        calls.append((method, url, identity))
        headers = {"X-Bug-Bounty": "Ini-Amin"}
        if content_type:
            headers["Content-Type"] = content_type
        req = urllib.request.Request(url, data=body, method=method,
                                     headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                raw = response.read()
                return FetchResult(
                    url=url, status=response.status,
                    body=raw.decode("utf-8", "replace"),
                    content_type=response.headers.get_content_type(),
                    final_url=response.geturl(),
                    headers={k.lower(): v for k, v in
                             response.headers.items()})
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            return FetchResult(
                url=url, status=exc.code,
                body=raw.decode("utf-8", "replace"),
                content_type=exc.headers.get_content_type(),
                final_url=url,
                headers={k.lower(): v for k, v in exc.headers.items()})

    def post_multipart(url, body, content_type, identity):
        return request("POST", url, body, content_type, identity)

    def fetch_page(url, identity):
        return request("GET", url, identity=identity)

    return post_multipart, fetch_page


def _fake_confirmer(fetch_page, calls, executed=True):
    """Simulate browser execution from the served document."""
    def confirm(url, nonce):
        calls.append((url, nonce))
        if not executed:
            return {"executed": False, "signals": {}, "error": None}
        targets = [url]
        page = fetch_page(url, "B")
        targets.extend(
            urlsplit(url)._replace(path=path).geturl()
            for path in re.findall(r'<object data="([^"]+)"', page.body))
        for target in targets:
            doc = fetch_page(target, "B")
            executable = any(token in doc.body for token in (
                "<script", "onload=", "onbegin=", "onerror=",
                "javascript:"))
            if nonce in doc.body and executable and \
                    doc.content_type in ("image/svg+xml", "text/html"):
                return {"executed": True,
                        "signals": {"dialog": nonce},
                        "screenshot": None, "error": None}
        return {"executed": False, "signals": {}, "error": None}
    return confirm


def _lane(lab, *, confirmer_executed=True, max_attempts=12):
    calls: list = []
    confirm_calls: list = []
    registered: list = []
    post_multipart, fetch_page = _adapter(calls)
    lane = UploadXssLane(
        post_multipart=post_multipart,
        fetch_page=fetch_page,
        confirm=_fake_confirmer(fetch_page, confirm_calls,
                                executed=confirmer_executed),
        register_plant=registered.append,
        config=UploadLaneConfig(
            planter="A", viewer="B",
            candidate_pages=(lab + "/gallery",),
            max_attempts_per_form=max_attempts))
    return lane, calls, confirm_calls, registered


def _lab_form(lab, action="/upload"):
    return PostForm(
        page_url=lab + "/", action=lab + action,
        fields=[("csrf", "tok", "hidden"), ("title", "", "text"),
                ("avatar", "", "file"), ("go", "Upload", "submit")],
        enctype="multipart/form-data")


def test_lab_upload_svg_confirmed_negative_and_cleanup(lab):
    lane, calls, confirm_calls, registered = _lane(lab)
    findings = lane.run([_lab_form(lab)])
    assert len(findings) == 1
    finding = findings[0]
    assert finding["type"] == "upload"
    assert finding["status"] == "confirmed"
    assert finding["parameter"] == "avatar"
    assert finding["location"] == "upload"
    assert finding["payload_name"] == "svg-script"
    assert finding["uploaded_url"].startswith(lab + "/files/")
    assert finding["uploaded_url"].endswith(".svg")
    assert finding["served_content_type"] == "image/svg+xml"
    assert finding["content_disposition"] == "inline"
    assert finding["planter_identity"] == "A"
    assert finding["viewer_identity"] == "B"
    assert finding["negative_control"]["executed"] is False
    assert finding["negative_control"]["method"] == "benign-svg-upload"
    assert finding["cleanup_status"] == "cleaned"
    # Payload and benign plants were both deleted from the lab.
    assert _LabHandler.files == {}
    assert {p["kind"] for p in registered} == {
        "upload-payload", "upload-benign"}
    assert all(p["cleanup_status"] == "cleaned" for p in registered)
    # Identity A planted, identity B viewed.
    posts = [c for c in calls if c[0] == "POST"]
    assert posts and all(c[2] == "A" for c in posts)
    assert confirm_calls[0][1] == finding["nonce"]
    assert lane.stats["upload_forms"] == 1
    assert lane.stats["upload_confirmed"] == 1
    assert lane.stats["upload_accepted"] == 1
    assert set(_LabHandler.identify_headers) == {"Ini-Amin"}


def test_lab_json_upload_response_confirmed(lab):
    lane, _calls, _confirm, _registered = _lane(lab)
    findings = lane.run([_lab_form(lab, action="/upload-json")])
    assert findings[0]["status"] == "confirmed"
    assert findings[0]["uploaded_url"].endswith(".svg")
    assert _LabHandler.files == {}


def test_lab_script_blocked_falls_back_to_onload(lab):
    _LabHandler.mode = "reject-script"
    lane, _calls, _confirm, registered = _lane(lab)
    findings = lane.run([_lab_form(lab)])
    finding = findings[0]
    assert finding["status"] == "confirmed"
    assert finding["payload_name"] == "svg-onload"
    assert [a["status_code"] for a in finding["attempts"]] == [400, 200]
    assert lane.stats["upload_rejected"] == 1
    assert registered[0]["cleanup_status"] == "not_present"
    assert _LabHandler.files == {}


def test_lab_benign_negative_direct(lab):
    calls: list = []
    post_multipart, fetch_page = _adapter(calls)
    body, header = build_multipart(
        [("csrf", "tok")], "avatar", "lasrbenign1234.svg",
        "image/svg+xml", benign_svg("lasrbenign1234").encode())
    response = post_multipart(lab + "/upload", body, header, "A")
    assert response.status == 200
    served = fetch_page(lab + "/files/lasrbenign1234.svg", "B")
    assert served.content_type == "image/svg+xml"
    assert "lasrbenign1234" in served.body
    assert "<script" not in served.body and "onload" not in served.body
    confirm = _fake_confirmer(fetch_page, [])
    assert confirm(served.final_url, NONCE)["executed"] is False
    fetch_page(lab + "/delete?name=lasrbenign1234.svg", "A")
    assert _LabHandler.files == {}


def test_lab_no_delete_path_reported_not_guessed(lab):
    _LabHandler.mode = "no-delete"
    lane, _calls, _confirm, registered = _lane(lab)
    findings = lane.run([_lab_form(lab)])
    assert findings[0]["status"] == "confirmed"
    assert findings[0]["cleanup_status"] == "no_delete_path"
    assert lane.stats["upload_cleanup_no_delete_path"] >= 1
    # Files remain because no delete path was discoverable.
    assert len(_LabHandler.files) == 2
    assert all(p["cleanup_status"] == "no_delete_path"
               for p in registered)


def test_lab_reflected_only_when_browser_does_not_execute(lab):
    lane, _calls, _confirm, _registered = _lane(
        lab, confirmer_executed=False, max_attempts=2)
    findings = lane.run([_lab_form(lab)])
    assert findings[0]["status"] == "reflected"
    assert findings[0]["nonce"] is not None
    assert findings[0]["cleanup_status"] == "cleaned"
    assert lane.stats["upload_confirmed"] == 0
    assert lane.stats["upload_attempts"] == 2
    assert _LabHandler.files == {}


def test_lab_all_uploads_rejected_no_finding(lab):
    _LabHandler.mode = "reject-all"
    lane, _calls, _confirm, registered = _lane(lab, max_attempts=3)
    assert lane.run([_lab_form(lab)]) == []
    assert lane.stats["upload_rejected"] == 3
    assert lane.stats["upload_accepted"] == 0
    assert all(p["cleanup_status"] == "not_present"
               for p in registered)
