"""Tests for the Self-Complete Captcha lane: detection, vault, enforcement, audio flow."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.captcha import (CaptchaError, CaptchaVault, classify_submission,
                          detect_from_html, enforcement_verdicts, inject_token,
                          mask_token, token_metadata)
from lasr.captcha_audio import (CaptchaAudioUnavailable, convert_audio,
                                parse_anchor, parse_payload, solve_recaptcha_audio)
from lasr.captcha_probe import probe_endpoint
from lasr.store import EventStore
from lasr.tools import HuntScope
from test_team import FakeBrowserBackend

ENTERPRISE_MARKUP = """
<div class="g-recaptcha"
     data-sitekey="6LcExampleSiteKey_abcdefghijklmnop"
     data-action="newsletter"></div>
<script src="https://www.google.com/recaptcha/enterprise.js?render=6LcExampleSiteKey_abcdefghijklmnop"></script>
<script>grecaptcha.enterprise.execute('6LcExampleSiteKey_abcdefghijklmnop', {action: 'newsletter'});</script>
"""

V2_MARKUP = """
<form>
  <div class="g-recaptcha" data-sitekey="6LcAnotherSiteKey_zyxwvutsrqponmlk"></div>
  <script src="https://www.google.com/recaptcha/api.js" async defer></script>
</form>
"""


def _browser(tmp_path, backend=None):
    from lasr.browser import BrowserTool
    store = EventStore(tmp_path / "lasr.db")
    tool = BrowserTool(store=store, run_id="captcha",
                       workspace=tmp_path / "ws",
                       scope=HuntScope.build("http://127.0.0.1:9999"),
                       identify=("X-Bug-Bounty", "Ini-Amin"),
                       backend=backend or FakeBrowserBackend())
    return tool, store


class _ScriptedBackend(FakeBrowserBackend):
    """Backend whose eval returns a page with a widget and a minted token."""

    def __init__(self, markup: str = ENTERPRISE_MARKUP, token: str = "0cAFcWeA-token-value-0123456789"):
        super().__init__()
        self.markup = markup
        self.token = token
        self.evaluated: list[str] = []

    def eval(self, page, js):
        self.evaluated.append(js)
        if "outerHTML" in js:
            return self.markup
        if "grecaptcha" in js:
            return {"token": self.token}
        return {"js": js}


# --- detection --------------------------------------------------------------

def test_detects_enterprise_widget_with_action():
    result = detect_from_html(ENTERPRISE_MARKUP, url="https://app.example.test/x")
    assert result["found"] is True
    assert result["version"] == "enterprise"
    assert result["sitekey"] == "6LcExampleSiteKey_abcdefghijklmnop"
    assert result["action"] == "newsletter"
    assert result["host"] == "app.example.test"


def test_detects_v2_checkbox():
    result = detect_from_html(V2_MARKUP)
    assert result["version"] in {"v2", "unknown"}
    assert result["sitekey"] == "6LcAnotherSiteKey_zyxwvutsrqponmlk"
    assert result["enterprise"] is False


def test_plain_text_mention_is_not_detection():
    result = detect_from_html("<p>we use recaptcha on the login page</p>")
    assert result["found"] is False and result["vendor"] == ""


# --- vault ------------------------------------------------------------------

def test_vault_returns_metadata_only_and_expires():
    now = [1000.0]
    vault = CaptchaVault(ttl_seconds=60, clock=lambda: now[0])
    meta = vault.store("app.example.test", "0cAFcWeA" + "x" * 40,
                       sitekey="6LcKey", action="login", version="enterprise")
    assert "token" not in meta
    assert meta["token_length"] == len("0cAFcWeA" + "x" * 40)
    assert vault.get("app.example.test").startswith("0cAFcWeA")
    now[0] += 61
    assert vault.get("app.example.test") == ""
    assert vault.metadata("app.example.test") is None
    assert vault.get("app.example.test", allow_expired=True).startswith("0cAFcWeA")


def test_vault_rejects_short_token():
    vault = CaptchaVault()
    with pytest.raises(CaptchaError):
        vault.store("h.test", "short")


def test_mask_token_is_not_reversible():
    masked = mask_token("0cAFcWeA-token-value-0123456789")
    assert "0cAFcWeA" not in masked
    assert masked.startswith("len=")


def test_token_metadata_shape():
    meta = token_metadata("a" * 32, host="h.test", sitekey="6Lc", action="a")
    assert meta["token_length"] == 32
    assert len(meta["token_sha256"]) == 64
    assert "token" not in meta


# --- injection --------------------------------------------------------------

def test_inject_token_into_json_body():
    body, mode = inject_token('{"username":"bob"}', "g-recaptcha-response", "tok-1234567890")
    assert mode == "json"
    assert json.loads(body)["g-recaptcha-response"] == "tok-1234567890"
    assert json.loads(body)["username"] == "bob"


def test_inject_token_replaces_existing_form_value():
    body, mode = inject_token("user=bob&g-recaptcha-response=",
                              "g-recaptcha-response", "tok")
    assert mode == "form"
    assert body.count("g-recaptcha-response=tok") == 1


def test_inject_token_rejects_non_body():
    with pytest.raises(CaptchaError):
        inject_token("not a form", "g-recaptcha-response", "tok")

# --- classification and verdicts -------------------------------------------

def test_classify_accepted_and_rejected():
    assert classify_submission(200, "captcha verification failed")["accepted"] is False
    assert classify_submission(200, "message sent")["accepted"] is None
    assert classify_submission(200, "ok", success_markers=["ok"])["accepted"] is True
    assert classify_submission(500, "")["accepted"] is False


def test_verdict_enforced_requires_rejected_control():
    submissions = [
        {"name": "control", "accepted": False},
        {"name": "no_token", "accepted": False},
        {"name": "token", "accepted": True},
    ]
    verdict = enforcement_verdicts(submissions)
    assert verdict["verdict"] == "enforced"
    assert verdict["confidence"] == "strong"


def test_verdict_flags_accepting_no_token():
    submissions = [
        {"name": "control", "accepted": None},
        {"name": "no_token", "accepted": True},
    ]
    verdict = enforcement_verdicts(submissions)
    assert verdict["verdict"] == "no_token_accepted"
    assert verdict["confidence"] == "weak"


def test_verdict_token_reuse():
    submissions = [
        {"name": "control", "accepted": False},
        {"name": "no_token", "accepted": False},
        {"name": "token", "accepted": True},
        {"name": "token_reuse", "accepted": True},
    ]
    verdict = enforcement_verdicts(submissions)
    assert verdict["verdict"] == "token_reuse_accepted"
    assert set(verdict["all_fired"]) == {"token_reuse_accepted"}


# --- browser action ---------------------------------------------------------

def test_browser_captcha_detect_and_mint(tmp_path):
    backend = _ScriptedBackend()
    tool, store = _browser(tmp_path, backend)
    ctx = {"role": "worker"}
    detected = tool.execute({"action": "captcha", "op": "detect",
                             "url": "http://127.0.0.1:9999/page"}, ctx)
    assert detected["found"] is True
    assert detected["sitekey"] == "6LcExampleSiteKey_abcdefghijklmnop"

    minted = tool.execute({"action": "captcha", "op": "mint",
                           "url": "http://127.0.0.1:9999/page"}, ctx)
    assert minted["minted"] is True
    assert minted["revealed"] is False
    assert "token" not in minted
    assert tool.captcha_vault.get("127.0.0.1") == backend.token
    events = [event.event_type for event in store.list_events(limit=100)]
    assert "browser.captcha_detected" in events
    assert "browser.captcha_minted" in events
    tool.close()
    store.close()


def test_browser_captcha_out_of_scope(tmp_path):
    tool, store = _browser(tmp_path)
    result = tool.execute({"action": "captcha", "op": "detect",
                           "url": "http://evil.example.test/"}, {"role": "worker"})
    assert result["error"] == "out_of_scope"
    tool.close()
    store.close()


# --- audio challenge --------------------------------------------------------

class _GoogleFixture(BaseHTTPRequestHandler):
    """Loopback stand-in for the reCAPTCHA audio challenge endpoints."""

    challenge_id = "challenge-abc"
    token = "0cAFcWeAaudiotoken0123456789"
    audio = b"ID3fakeaudio"
    last_form: dict[str, str] = {}

    def log_message(self, *args):  # silence the server
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        if path.endswith("/anchor"):
            body = ('<html><input type="hidden" id="recaptcha-token" '
                    'value="anchor-token-xyz"></html>').encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path.endswith("/payload"):
            self.send_response(200)
            self.send_header("Content-Type", "audio/mpeg")
            self.send_header("Content-Length", str(len(self.audio)))
            self.end_headers()
            self.wfile.write(self.audio)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        path = self.path.split("?")[0]
        if path.endswith("/reload"):
            payload = {"rresp": [None, self.challenge_id, None, None, None, None, ""]}
            body = (")]}'\n" + json.dumps(payload)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path.endswith("/userverify"):
            length = int(self.headers.get("Content-Length") or 0)
            form = self.rfile.read(length).decode() if length else ""
            _GoogleFixture.last_form = dict(
                pair.split("=", 1) for pair in form.split("&") if "=" in pair)
            accepted = "response=" in form and "c=challenge-abc" in form
            payload = {"rresp": [None, None, None,
                                 self.token if accepted else "",
                                 None, None,
                                 "" if accepted else "invalid answer"]}
            body = (")]}'" + json.dumps(payload)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


@pytest.fixture()
def google_fixture():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _GoogleFixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_solve_audio_end_to_end(google_fixture):
    result = solve_recaptcha_audio(
        "6LcExampleSiteKey_abcdefghijklmnop",
        rel=google_fixture,
        host_allowed=lambda host: host in {"127.0.0.1"},
        stt=lambda wav: "hello world",
        max_attempts=1)
    assert result.get("error") is None, result
    assert result["token"] == _GoogleFixture.token
    assert result["steps"][0].startswith("anchor:200")
    assert any(step.startswith("userverify:200") for step in result["steps"])


def test_solve_audio_honours_host_gate(google_fixture):
    result = solve_recaptcha_audio(
        "6LcExampleSiteKey_abcdefghijklmnop", rel=google_fixture,
        host_allowed=lambda host: False, stt=lambda wav: "x")
    assert result["error"] in {"challenge_failed", "host_not_allowed"}


def test_solve_audio_missing_stt_reports_unavailable(google_fixture):
    def no_stt(model=""):
        raise CaptchaAudioUnavailable("no backend installed")

    result = solve_recaptcha_audio(
        "6LcExampleSiteKey_abcdefghijklmnop", rel=google_fixture,
        host_allowed=lambda host: True, stt=None, max_attempts=1)
    assert result["error"] in {"stt_unavailable", "challenge_failed",
                               "payload_unavailable", "challenge_unavailable"}


def test_parse_payload_and_anchor():
    raw = (")]}'\n" + json.dumps({"rresp": [None, "cid", None, "tok", None, None, "m"]}))
    parsed = parse_payload(json.loads(raw.split("\n", 1)[1]))
    assert parsed["challenge_id"] == "cid" and parsed["result_token"] == "tok"
    assert parse_anchor('value="abc" id="recaptcha-token"') == "abc"


def test_convert_audio_without_ffmpeg(monkeypatch):
    monkeypatch.setattr("lasr.captcha_audio.shutil.which", lambda name: None)
    assert convert_audio(b"rawbytes") == b"rawbytes"


# --- digit normalisation ----------------------------------------------------

def test_normalize_digits_words_numerals_and_homophones():
    from lasr.captcha import normalize_digits

    assert normalize_digits("four two nine") == "429"
    assert normalize_digits("4 2 9") == "429"
    assert normalize_digits("for 2 9") == "429"
    assert normalize_digits("Seven-three-one") == "731"
    assert normalize_digits("") == ""
    assert normalize_digits("no digits here") == ""


def test_normalize_digits_ignores_stray_homophones_when_answer_is_clear():
    from lasr.captcha import normalize_digits

    # "to" and "for" are homophones, but the four unambiguous digits are the
    # answer: a garbled transcript must not inject phantom digits.
    assert normalize_digits("four two nine one for you") == "4291"
    assert normalize_digits("oh eight five three") == "853"


def test_solve_audio_normalizes_transcript_before_verify(google_fixture):
    result = solve_recaptcha_audio(
        "6LcExampleSiteKey_abcdefghijklmnop", rel=google_fixture,
        host_allowed=lambda host: host == "127.0.0.1",
        stt=lambda wav: "five oh seven", max_attempts=1)
    assert result.get("error") is None, result
    assert _GoogleFixture.last_form.get("response") == "507"
    assert result["transcript_length"] == len("five oh seven")
    assert result["answer_length"] == 3


# --- probe ------------------------------------------------------------------

def test_probe_endpoint_matrix_with_loopback(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    from lasr.tools import ToolExecutor
    scope = HuntScope.build("http://127.0.0.1:9999")
    ToolExecutor(store=store, run_id="probe", workspace=tmp_path / "ws",
                         scope=scope)

    calls: list[str] = []
    used: set[str] = set()

    def http(**kwargs):
        body = str(kwargs.get("body") or "")
        token = ""
        try:
            token = json.loads(body).get("g-recaptcha-response", "")
        except json.JSONDecodeError:
            token = ""
        calls.append(token)
        # A real siteverify rejects a replayed token: single use.
        if token == "good-token-value-1234567890" and token not in used:
            used.add(token)
            return {"status": 200, "body": "thanks, message sent"}
        return {"status": 403, "body": "captcha verification failed"}

    vault = CaptchaVault()
    vault.store("127.0.0.1", "good-token-value-1234567890")
    result = probe_endpoint(
        "http://127.0.0.1:9999/submit", vault=vault, http=http,
        success_markers=["message sent"])
    assert result["verdict"] == "enforced", result
    assert result["confidence"] == "strong"
    names = [item["name"] for item in result["submissions"]]
    assert names[:4] == ["control", "no_token", "token", "garbage_token"]
    assert result["submissions"][2]["accepted"] is True
    assert result["submissions"][1]["accepted"] is False
    assert all("good-token" not in item["body_sha256"]
               for item in result["requests"])
    store.close()


def test_probe_flags_endpoint_that_ignores_tokens(tmp_path):
    store = EventStore(tmp_path / "lasr.db")
    from lasr.tools import ToolExecutor
    scope = HuntScope.build("http://127.0.0.1:9999")
    ToolExecutor(store=store, run_id="probe2", workspace=tmp_path / "ws",
                         scope=scope)

    def http(**kwargs):
        return {"status": 200, "body": "message sent"}

    result = probe_endpoint("http://127.0.0.1:9999/contact", http=http,
                            success_markers=["message sent"])
    assert result["verdict"] == "no_token_accepted"
    assert result["confidence"] == "weak"
    store.close()


# --- CSP-blocked widget recovery -------------------------------------------

def test_mint_js_includes_dynamic_api_loader(tmp_path):
    backend = _ScriptedBackend()
    tool, store = _browser(tmp_path, backend)
    try:
        minted = tool.execute({"action": "captcha", "op": "mint",
                               "url": "http://127.0.0.1:9999/page",
                               "sitekey": "6LcExampleSiteKey_abcdefghijklmnop",
                               "version": ""}, {"role": "worker"})
        assert minted["minted"] is True
        mint_js = [js for js in backend.evaluated if "grecaptcha" in js]
        assert mint_js
        assert "recaptcha/api.js?render=explicit" in mint_js[-1]
    finally:
        tool.close()
        store.close()


class _CspBlockedBackend(_ScriptedBackend):
    """Mint eval reports the widget missing until the loader source has
    been injected through the evaluate channel (CSP recovery)."""

    def __init__(self):
        super().__init__()
        self.api_injected = False
        self.mint_calls = 0

    def eval(self, page, js):
        self.evaluated.append(js)
        if "__api_loaded__" in js:
            self.api_injected = True
            return {"injected": True}
        if "_loadApi" in js:
            self.mint_calls += 1
            if not self.api_injected:
                return {"error": "grecaptcha_missing"}
            return {"token": self.token}
        if "outerHTML" in js:
            return self.markup
        return {"js": js}


def test_mint_recovers_by_injecting_loader_source(tmp_path, monkeypatch):
    import lasr.browser as browser_mod
    monkeypatch.setattr(
        browser_mod, "_fetch_recaptcha_api",
        lambda mode: "__api_loaded__=true;")
    backend = _CspBlockedBackend()
    tool, store = _browser(tmp_path, backend)
    try:
        minted = tool.execute({"action": "captcha", "op": "mint",
                               "url": "http://127.0.0.1:9999/page",
                               "sitekey": "6LcExampleSiteKey_abcdefghijklmnop",
                               "version": ""}, {"role": "worker"})
        assert minted["minted"] is True, minted
        assert backend.api_injected is True
        assert backend.mint_calls == 2
        assert tool.captcha_vault.get("127.0.0.1") == backend.token
    finally:
        tool.close()
        store.close()


class _AlwaysMissingBackend(_ScriptedBackend):
    """Mint eval always reports the widget missing (even after the
    loader-source injection); used to prove the MITM recovery path is
    skipped cleanly for non-Camoufox backends."""

    def eval(self, page, js):
        self.evaluated.append(js)
        if "_loadApi" in js:
            return {"error": "grecaptcha_missing"}
        if "outerHTML" in js:
            return self.markup
        return {"js": js}


def test_mint_mitm_recovery_skipped_for_fake_backend(tmp_path, monkeypatch):
    import lasr.browser as browser_mod
    monkeypatch.setattr(
        browser_mod, "_fetch_recaptcha_api",
        lambda mode: "__api_loaded__=true;")
    backend = _AlwaysMissingBackend()
    tool, store = _browser(tmp_path, backend)
    try:
        minted = tool.execute({"action": "captcha", "op": "mint",
                               "url": "http://127.0.0.1:9999/page",
                               "sitekey": "6LcExampleSiteKey_abcdefghijklmnop",
                               "version": ""}, {"role": "worker"})
        assert minted["minted"] is False
        assert minted["error"] == "captcha_token_missing"
        assert "grecaptcha_missing" in minted["message"]
    finally:
        tool.close()
        store.close()


def test_mint_js_v2_renders_first_and_v3_executes_directly(tmp_path):
    backend = _ScriptedBackend()
    tool, store = _browser(tmp_path, backend)
    try:
        tool.execute({"action": "captcha", "op": "mint",
                      "url": "http://127.0.0.1:9999/page",
                      "sitekey": "6LcExampleSiteKey_abcdefghijklmnop",
                      "version": ""}, {"role": "worker"})
        v2_js = [js for js in backend.evaluated if "_loadApi" in js][-1]
        assert "grecaptcha.render(_div" in v2_js
        assert "error-callback" in v2_js
        assert "appendChild(_div)" in v2_js

        tool.execute({"action": "captcha", "op": "mint",
                      "url": "http://127.0.0.1:9999/page",
                      "sitekey": "6LcExampleSiteKey_abcdefghijklmnop",
                      "version": "v3"}, {"role": "worker"})
        v3_js = [js for js in backend.evaluated if "_loadApi" in js][-1]
        assert "grecaptcha.render(_div" not in v3_js
        assert "grecaptcha.execute('6LcExampleSiteKey_abcdefghijklmnop'" in v3_js \
            or 'grecaptcha.execute("6LcExampleSiteKey_abcdefghijklmnop"' in v3_js
    finally:
        tool.close()
        store.close()


def test_enterprise_mint_js_ready_checks_enterprise_execute(tmp_path):
    backend = _ScriptedBackend()
    tool, store = _browser(tmp_path, backend)
    try:
        tool.execute({"action": "captcha", "op": "mint",
                      "url": "http://127.0.0.1:9999/page",
                      "sitekey": "6LcExampleSiteKey_abcdefghijklmnop",
                      "version": "enterprise"}, {"role": "worker"})
        mint_js = [js for js in backend.evaluated if "_loadApi" in js][-1]
        assert "window.grecaptcha.enterprise.execute" in mint_js
        assert "window.grecaptcha.enterprise && window.grecaptcha.enterprise.execute" in mint_js
    finally:
        tool.close()
        store.close()


class _FakeMouse:
    def __init__(self):
        self.calls = []

    def move(self, x, y, steps=0):
        self.calls.append(("move", x, y, steps))

    def click(self, x, y):
        self.calls.append(("click", x, y))


class _FakeEl:
    def bounding_box(self):
        return {"x": 100.0, "y": 200.0, "width": 300.0, "height": 80.0}


class _FakeAnchorFrame:
    name = "a-xyz"
    url = "https://www.google.com/recaptcha/api2/anchor?k=sitekey&co=origin"

    def evaluate(self, js):
        return {"x": 14.0, "y": 17.0}

    def frame_element(self):
        return _FakeEl()


class _FakePage:
    def __init__(self):
        self.frames = [_FakeAnchorFrame()]
        self.mouse = _FakeMouse()


def test_backend_click_anchor_uses_mouse_only():
    from lasr.browser import CamoufoxBackend
    backend = CamoufoxBackend()
    page = _FakePage()
    out = backend.click_anchor(page)
    assert out["clicked"] is True
    assert out["x"] == 114.0 and out["y"] == 217.0
    kinds = [c[0] for c in page.mouse.calls]
    assert kinds == ["move", "click"]


def test_backend_frames_listing():
    from lasr.browser import CamoufoxBackend
    backend = CamoufoxBackend()
    frames = backend.frames(_FakePage())
    assert frames and frames[0]["name"] == "a-xyz"
    assert "anchor" in frames[0]["url"]


class _AnchorFlowBackend(_ScriptedBackend):
    """Frames start anchor-only; after click_anchor a bframe appears."""

    def __init__(self):
        super().__init__()
        self.order: list[str] = []
        self._factory_state = 0

    def frames(self, page):
        self.order.append("frames")
        if self._factory_state == 0:
            return [{"name": "a-xyz",
                     "url": "https://www.google.com/recaptcha/api2/anchor?k=key"}]
        return [{"name": "a-xyz",
                 "url": "https://www.google.com/recaptcha/api2/anchor?k=key"},
                {"name": "b-xyz",
                 "url": "https://www.google.com/recaptcha/api2/bframe?k=key"}]

    def click_anchor(self, page):
        self.order.append("click_anchor")
        self._factory_state = 1
        return {"clicked": True, "x": 114.0, "y": 217.0}

    def screenshot(self, page):
        self.order.append("screenshot")
        return b"\x89PNG\r\n\x1a\nfake-challenge-shot"

    def eval(self, page, js):
        if "_loadApi" in js:
            self.order.append("mint_eval")
        return super().eval(page, js)


def test_mint_anchor_flow_screenshots_bframe(tmp_path):
    backend = _AnchorFlowBackend()
    tool, store = _browser(tmp_path, backend)
    try:
        minted = tool.execute({"action": "captcha", "op": "mint",
                               "url": "http://127.0.0.1:9999/page",
                               "sitekey": "6LcExampleSiteKey_abcdefghijklmnop",
                               "version": ""}, {"role": "worker"})
        assert minted["minted"] is True, minted
        challenge = minted["challenge"]
        assert challenge["anchor_clicked"] is True
        assert challenge["challenge_present"] is True
        assert challenge["screenshot"]["evidence_sha256"]
        assert backend.order[:4] == ["frames", "click_anchor",
                                     "frames", "screenshot"]
        assert "mint_eval" in backend.order
        events = [e.event_type for e in store.list_events(limit=200)]
        assert "browser.captcha_challenge" in events
    finally:
        tool.close()
        store.close()


def test_headed_v3_skipped_for_fake_backend(tmp_path):
    backend = _ScriptedBackend()
    tool, store = _browser(tmp_path, backend)
    try:
        out = tool._captcha_headed_v3(
            context={"role": "worker"}, args={},
            target_url="http://127.0.0.1:9999/page",
            mint_call_js="async () => ({token: 'x'})", mode="render")
        assert out is None
    finally:
        tool.close()
        store.close()


class _BridgeBackend(_ScriptedBackend):
    """Simulates a page whose main world already loaded grecaptcha:
    bridge setup reports exec available, injected program produces a
    token in the DOM attribute the poll reads."""

    def __init__(self, *, bridge_error: str | None = None):
        super().__init__()
        self.bridge_error = bridge_error
        self.injected = False
        self.mint_calls = 0

    def eval(self, page, js):
        if "data-lastr-g" in js and "setAttribute" in js:
            return '{"exec": true, "ent": false}'
        if "data-lastr-token" in js and "createElement" in js:
            self.injected = True
            return True
        if "getAttribute('data-lastr-token')" in js:
            if self.bridge_error:
                return {"token": None, "error": self.bridge_error}
            return {"token": "bridge-token-value-0123456789", "error": None}
        if "_loadApi" in js:
            self.mint_calls += 1
        return super().eval(page, js)


def test_mint_bridge_main_world_token(tmp_path):
    backend = _BridgeBackend()
    tool, store = _browser(tmp_path, backend)
    try:
        minted = tool.execute({"action": "captcha", "op": "mint",
                               "url": "http://127.0.0.1:9999/page",
                               "sitekey": "6LcExampleSiteKey_abcdefghijklmnop",
                               "version": "v3"}, {"role": "worker"})
        assert minted["minted"] is True, minted
        assert backend.injected is True
        assert backend.mint_calls == 0  # bridge short-circuits evaluate mint
        assert tool.captcha_vault.get("127.0.0.1") == "bridge-token-value-0123456789"
    finally:
        tool.close()
        store.close()


def test_mint_bridge_error_surfaces(tmp_path):
    backend = _BridgeBackend(bridge_error="Invalid site key")
    tool, store = _browser(tmp_path, backend)
    try:
        minted = tool.execute({"action": "captcha", "op": "mint",
                               "url": "http://127.0.0.1:9999/page",
                               "sitekey": "6LcExampleSiteKey_abcdefghijklmnop",
                               "version": "v3"}, {"role": "worker"})
        assert minted["minted"] is False
        assert minted["error"] == "grecaptcha_bridge_failed"
        assert "Invalid site key" in minted["message"]
    finally:
        tool.close()
        store.close()


def test_vault_store_context_binding():
    vault = CaptchaVault()
    tok = "0cAFcWeA" + "x" * 40
    meta = vault.store(
        "app.example.test", tok, sitekey="6LcKey", action="login",
        version="v2",
        context={"user_agent": "Mozilla/5.0 Firefox/158.0",
                 "tls_impersonate": "firefox",
                 "proxy_host": "127.0.0.1:25401",
                 "cookie_names": ["session"], "cookie_count": 1,
                 "via": "headed"})
    assert meta["context"]["tls_impersonate"] == "firefox"
    assert meta["context"]["via"] == "headed"
    assert meta["context"]["cookie_names"] == ["session"]
    assert vault.get("app.example.test") == tok
    assert vault.metadata("app.example.test")["context"]["proxy_host"] == "127.0.0.1:25401"


class _TextareaBackend(_ScriptedBackend):
    """Anchor click fills g-recaptcha-response without a challenge."""

    def __init__(self):
        super().__init__()
        self.mint_calls = 0

    def frames(self, page):
        return [{"name": "a-x",
                 "url": "https://www.google.com/recaptcha/api2/anchor?k=k"}]

    def click_anchor(self, page):
        return {"clicked": True, "x": 10.0, "y": 10.0}

    def eval(self, page, js):
        if "g-recaptcha-response" in js and "querySelectorAll" not in js:
            return "anchor-token-value-0123456789"
        if "querySelectorAll" in js:
            return []
        if "_loadApi" in js:
            self.mint_calls += 1
        return super().eval(page, js)


def test_anchor_textarea_token_adopted_without_mint_eval(tmp_path):
    backend = _TextareaBackend()
    tool, store = _browser(tmp_path, backend)
    try:
        minted = tool.execute({"action": "captcha", "op": "mint",
                               "url": "http://127.0.0.1:9999/page",
                               "sitekey": "6LcExampleSiteKey_abcdefghijklmnop",
                               "version": "v2"}, {"role": "worker"})
        assert minted["minted"] is True, minted
        assert backend.mint_calls == 0
        assert tool.captcha_vault.get("127.0.0.1") == \
            "anchor-token-value-0123456789"
        assert minted["context"]["via"] == "anchor"
    finally:
        tool.close()
        store.close()


class _InvisibleBackend(_ScriptedBackend):
    """Page with an invisible widget: no anchor iframe in DOM probe,
    but main-world grecaptcha.execute available via bridge setup."""

    def __init__(self):
        super().__init__()
        self.anchor_clicks = 0
        self.injected = False

    def frames(self, page):
        return []

    def click_anchor(self, page):
        self.anchor_clicks += 1
        return {"clicked": True}

    def eval(self, page, js):
        if "data-lastr-g" in js and "setAttribute" in js:
            return '{"exec": true, "ent": false}'
        if "data-lastr-token" in js and "createElement" in js:
            self.injected = True
            return True
        if "getAttribute('data-lastr-token')" in js:
            return {"token": "invisible-token-0123456789", "error": None}
        if "querySelectorAll('iframe')" in js and "data-size" in js:
            return {"has_anchor_iframe": False, "anchor_box": None,
                    "data_size": "invisible", "has_sitekey": True,
                    "data_callback": ""}
        return super().eval(page, js)


def test_invisible_widget_skips_anchor_click_uses_bridge(tmp_path):
    backend = _InvisibleBackend()
    tool, store = _browser(tmp_path, backend)
    try:
        minted = tool.execute({"action": "captcha", "op": "mint",
                               "url": "http://127.0.0.1:9999/page",
                               "sitekey": "6LcExampleSiteKey_abcdefghijklmnop",
                               "version": ""}, {"role": "worker"})
        assert minted["minted"] is True, minted
        assert backend.anchor_clicks == 0
        assert minted["challenge"]["flow"] == "invisible"
        assert tool.captcha_vault.get("127.0.0.1") == \
            "invisible-token-0123456789"
    finally:
        tool.close()
        store.close()


class _SubmitBackend(_BridgeBackend):
    def __init__(self):
        super().__init__()
        self.posted = False
        self.clicked_selector = None

    def click(self, page, selector=None, **kwargs):
        self.clicked_selector = selector
        self.posted = True
        return {"url": page.url if hasattr(page, "url") else "",
                "title": "", "humanized": True}

    def drain_network(self, page=None):
        if self.posted:
            return [{"kind": "request", "method": "POST",
                     "url": "http://127.0.0.1:9999/auth/json/"}]
        return []

    def storage_state(self, page=None):
        return {"cookies": [{"name": "session", "value": "abc"}],
                "origins": []}

    def eval(self, page, js):
        if 'button[type="submit"]' in js and "querySelector(" in js:
            return "#signup-btn"
        return super().eval(page, js)


def test_submit_after_token_clicks_and_saves_storage_state(tmp_path):
    backend = _SubmitBackend()
    tool, store = _browser(tmp_path, backend)
    try:
        minted = tool.execute({"action": "captcha", "op": "mint",
                               "url": "http://127.0.0.1:9999/signup",
                               "sitekey": "6LcExampleSiteKey_abcdefghijklmnop",
                               "version": "v3",
                               "submit_after_token": True},
                              {"role": "worker"})
        assert minted["minted"] is True, minted
        assert backend.clicked_selector == "#signup-btn"
        challenge = minted["challenge"]
        assert challenge["submit_post_seen"] is True
        assert challenge["submit_url"] == "/auth/json/"
        saved_path = challenge["storage_state_path"]
        assert (tool.workspace / saved_path).is_file()
        events = [e.event_type for e in store.list_events(limit=200)]
        assert "browser.captcha_session_saved" in events
    finally:
        tool.close()
        store.close()
