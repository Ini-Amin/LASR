"""Browser flow checks for the dashboard provider settings dialog.

PYTHONPATH=src python tests/dashboard_browser_settings.py
"""

import json
import os
import tempfile
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from dashboard_fixtures import seed_review
from lasr.dashboard import DashboardServer


class _ModelsHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802
        server = self.server
        server.seen.append(
            {
                "path": self.path,
                "authorization": self.headers.get("Authorization", ""),
            }
        )
        body = json.dumps(
            {"data": [{"id": model} for model in server.models]}
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _ModelsServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, models):
        super().__init__(("127.0.0.1", 0), _ModelsHandler)
        self.models = list(models)
        self.seen = []

    @property
    def base_url(self):
        return f"http://127.0.0.1:{self.server_address[1]}/v1"


@contextmanager
def fake_models(models):
    server = _ModelsServer(models)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def assert_labeled(page):
    unlabeled = page.evaluate(
        """() => {
          const dialog = document.getElementById("settings-dialog");
          const missing = [];
          for (const el of dialog.querySelectorAll("input, select, textarea")) {
            if (el.type === "hidden") continue;
            let ok = Boolean(el.getAttribute("aria-label"));
            if (!ok && el.id) {
              ok = Boolean(dialog.querySelector(`label[for="${CSS.escape(el.id)}"]`));
            }
            if (!ok) ok = Boolean(el.closest("label"));
            if (!ok) missing.push(el.id || el.outerHTML.slice(0, 80));
          }
          return missing;
        }"""
    )
    assert unlabeled == [], unlabeled


def assert_fit(page, dialog, content, width, label=""):
    assert content.evaluate(
        "(el) => el.scrollWidth <= el.clientWidth"
    ), ("content overflow", width, label)
    assert dialog.evaluate(
        "(el) => el.scrollWidth <= el.clientWidth"
    ), ("dialog overflow", width, label)
    assert page.evaluate(
        "document.documentElement.scrollWidth <= innerWidth"
    ), ("page overflow", width, label)


def check():
    with tempfile.TemporaryDirectory(prefix="lasr-settings-ui-") as tmp:
        providers_path = Path(tmp) / "providers.json"
        db = Path(tmp) / "review.db"
        seed_review(db)
        with fake_models(["llama3", "qwen2.5-coder", "deep-model"]) as models:
            server = DashboardServer(
                db, port=0, providers_path=providers_path
            ).start()
            try:
                with sync_playwright() as p:
                    browser = p.chromium.launch(
                        executable_path=os.environ.get("LASR_TEST_CHROMIUM")
                        or None,
                        args=["--no-sandbox"],
                    )
                    context = browser.new_context(
                        viewport={"width": 1440, "height": 1000},
                        reduced_motion="reduce",
                        permissions=["clipboard-read", "clipboard-write"],
                    )
                    page = context.new_page()
                    errors = []
                    remote = []
                    page.on("pageerror", lambda error: errors.append(str(error)))

                    def route_handler(route):
                        if route.request.url.startswith(server.base_url):
                            route.continue_()
                        else:
                            remote.append(route.request.url)
                            route.abort()

                    context.route("**/*", route_handler)
                    page.goto(server.base_url)
                    expect(page.locator("#connection")).to_have_text(
                        "API connected"
                    )
                    expect(
                        page.locator("#settings-status-dot")
                    ).to_have_attribute("data-state", "warning")

                    # Gear opens Settings through the keyboard; title and labels
                    # are announced.
                    gear = page.locator("#settings-button")
                    expect(gear).to_be_visible()
                    expect(gear).to_have_accessible_name("Provider settings")
                    gear.focus()
                    page.keyboard.press("Enter")
                    dialog = page.locator("#settings-dialog")
                    expect(dialog).to_be_visible()
                    expect(page.locator("#settings-title")).to_have_text(
                        "Providers and API keys"
                    )
                    content = dialog.locator("#settings-content")
                    expect(content).to_contain_text("Quick setup")
                    box = content.bounding_box()
                    assert box is not None and box["width"] > 600, box
                    assert_labeled(page)

                    # Simple setup: preset, custom base URL, draft probe,
                    # model list search, picker sync, manual fallback, save.
                    preset = dialog.get_by_label("Provider preset")
                    preset.select_option("ollama")
                    expect(dialog.get_by_label("Base URL")).to_have_value(
                        "http://127.0.0.1:11434/v1"
                    )
                    dialog.get_by_label("Base URL").fill(models.base_url)
                    dialog.get_by_label("Connection name").fill("local")
                    dialog.get_by_label("API key", exact=True).fill(
                        "setup-secret-key-001"
                    )
                    dialog.get_by_role(
                        "button", name="Test connection", exact=True
                    ).click()
                    expect(content).to_contain_text(
                        "connected; 3 model(s) available"
                    )
                    dialog.get_by_role(
                        "button", name="Load models", exact=True
                    ).click()
                    expect(content).to_contain_text(
                        "3 models loaded from this endpoint."
                    )
                    assert not providers_path.exists()
                    dialog.get_by_label("Search loaded models").fill(
                        "QWEN CODER"
                    )
                    options = dialog.locator(
                        "#settings-simple-model-select option"
                    )
                    expect(options).to_have_count(2)
                    assert options.evaluate_all(
                        "opts => opts.map(o => o.value)"
                    ) == ["", "qwen2.5-coder"]
                    dialog.get_by_label("Pick a loaded model").select_option(
                        "qwen2.5-coder"
                    )
                    manual = dialog.get_by_label("Model id (manual entry)")
                    expect(manual).to_have_value("qwen2.5-coder")
                    expect(dialog.get_by_label("Model name")).to_have_value(
                        "qwen2.5-coder"
                    )
                    manual.fill("llama3-manual")
                    dialog.get_by_label("Model name").fill("fast")
                    dialog.get_by_label("Reviewer").select_option("same")
                    dialog.get_by_role(
                        "button", name="Save setup", exact=True
                    ).click()
                    expect(page.locator("#settings-status-line")).to_contain_text(
                        "Ready"
                    )
                    expect(
                        page.locator("#settings-status-dot")
                    ).to_have_attribute("data-state", "ready")
                    foot = page.locator("#settings-foot-status")
                    expect(foot).to_contain_text("Setup saved.")
                    expect(foot).to_contain_text(
                        "Planner and 1 worker use 'fast' on local."
                    )
                    expect(dialog).not_to_contain_text("setup-secret-key-001")
                    expect(content.locator(".settings-checklist li.ok")).to_have_count(5)
                    saved = json.loads(providers_path.read_text(encoding="utf-8"))
                    assert saved["version"] == 2
                    assert saved["default"] == "fast"
                    assert saved["connections"]["local"]["base_url"] == models.base_url
                    assert (
                        saved["connections"]["local"]["api_key"]
                        == "setup-secret-key-001"
                    )
                    assert saved["profiles"]["fast"]["model"] == "llama3-manual"
                    assert saved["routing"]["planner"] == "fast"
                    assert saved["routing"]["workers"] == ["fast"]
                    assert saved["routing"]["reviewer_enabled"] is True

                    # Unsaved changes guard: close button keeps edits until
                    # confirmed; Escape also confirms; discard restores focus.
                    base_url = dialog.get_by_label("Base URL")
                    base_url.fill(models.base_url + "/draft")
                    dialog.get_by_role(
                        "button", name="Close provider settings"
                    ).click()
                    confirm = dialog.locator("#settings-confirm")
                    expect(confirm).to_be_visible()
                    expect(confirm).to_contain_text("You have unsaved changes.")
                    expect(dialog).to_be_visible()
                    expect(base_url).to_have_value(models.base_url + "/draft")
                    confirm.get_by_role(
                        "button", name="Keep editing", exact=True
                    ).click()
                    expect(confirm).to_be_hidden()
                    expect(base_url).to_have_value(models.base_url + "/draft")
                    page.keyboard.press("Escape")
                    expect(confirm).to_be_visible()
                    confirm.get_by_role(
                        "button", name="Discard changes", exact=True
                    ).click()
                    expect(dialog).to_be_hidden()
                    expect(gear).to_be_focused()

                    # Reopen: discarded draft is gone. Switching mode with a
                    # dirty form also asks before discarding.
                    gear.click()
                    expect(dialog).to_be_visible()
                    expect(content).to_contain_text("Quick setup")
                    expect(dialog.get_by_label("Base URL")).to_have_value(
                        models.base_url
                    )
                    dialog.get_by_label("Base URL").fill(models.base_url + "/x")
                    dialog.locator("#settings-mode-advanced").click()
                    expect(confirm).to_be_visible()
                    confirm.get_by_role(
                        "button", name="Keep editing", exact=True
                    ).click()
                    expect(content).to_contain_text("Quick setup")
                    dialog.locator("#settings-mode-advanced").click()
                    expect(confirm).to_be_visible()
                    confirm.get_by_role(
                        "button", name="Discard changes", exact=True
                    ).click()
                    nav = dialog.locator("#settings-nav")
                    expect(
                        dialog.get_by_role("tab", name="Connections", exact=True)
                    ).to_have_attribute("aria-selected", "true")
                    expect(nav.get_by_role("tab")).to_have_count(4)
                    prefs = page.evaluate(
                        "JSON.parse(localStorage.getItem('lasr.settings'))"
                    )
                    assert prefs["mode"] == "advanced", prefs

                    # Connections: test saved row, create with draft probe,
                    # clone copies key server-side, delete conflict and delete.
                    row_local = dialog.locator('[data-connection="local"]')
                    expect(row_local).to_be_visible()
                    expect(row_local).to_contain_text("Untested")
                    assert_labeled(page)
                    row_local.get_by_role(
                        "button", name="Test connection local", exact=True
                    ).click()
                    expect(row_local.locator(".settings-health")).to_have_text(
                        "Healthy"
                    )
                    expect(row_local).to_contain_text(
                        "connected; 3 model(s) available"
                    )
                    dialog.get_by_role(
                        "button", name="New connection", exact=True
                    ).click()
                    dialog.get_by_label("Connection name").fill("local-copy")
                    dialog.get_by_label("Base URL").fill(models.base_url)
                    dialog.get_by_label("API key", exact=True).fill(
                        "draft-secret-key-002"
                    )
                    dialog.get_by_role(
                        "button", name="Probe draft connection", exact=True
                    ).click()
                    expect(dialog).to_contain_text(
                        "connected; 3 model(s) available"
                    )
                    after_probe = json.loads(
                        providers_path.read_text(encoding="utf-8")
                    )
                    assert "local-copy" not in after_probe["connections"]
                    dialog.get_by_role(
                        "button", name="Save connection", exact=True
                    ).click()
                    expect(
                        dialog.locator('[data-connection="local-copy"]')
                    ).to_be_visible()
                    expect(foot).to_contain_text(
                        "Connection 'local-copy' saved."
                    )
                    saved = json.loads(providers_path.read_text(encoding="utf-8"))
                    assert (
                        saved["connections"]["local-copy"]["api_key"]
                        == "draft-secret-key-002"
                    )
                    expect(dialog).not_to_contain_text("draft-secret-key-002")

                    row_local.get_by_role(
                        "button", name="Clone connection local", exact=True
                    ).click()
                    expect(foot).to_contain_text(
                        "Connection cloned to 'local_copy'."
                    )
                    expect(
                        dialog.locator('[data-connection="local_copy"]')
                    ).to_be_visible()
                    saved = json.loads(providers_path.read_text(encoding="utf-8"))
                    assert (
                        saved["connections"]["local_copy"]["api_key"]
                        == "setup-secret-key-001"
                    )
                    row_local.get_by_role(
                        "button", name="Delete connection local", exact=True
                    ).click()
                    expect(row_local).to_contain_text(
                        "Cannot delete connection 'local'"
                    )
                    expect(row_local).to_contain_text("models using it: fast")
                    dialog.locator('[data-connection="local-copy"]').get_by_role(
                        "button", name="Delete connection local-copy", exact=True
                    ).click()
                    expect(
                        dialog.locator('[data-connection="local-copy"]')
                    ).to_have_count(0)
                    dialog.locator('[data-connection="local_copy"]').get_by_role(
                        "button", name="Delete connection local_copy", exact=True
                    ).click()
                    expect(
                        dialog.locator('[data-connection="local_copy"]')
                    ).to_have_count(0)

                    # Models: usage labels, delete disabled, import from saved
                    # connection and test a listed model.
                    dialog.get_by_role(
                        "tab", name="Models", exact=True
                    ).click()
                    expect(
                        dialog.get_by_role("tab", name="Models", exact=True)
                    ).to_have_attribute("aria-selected", "true")
                    row_fast = dialog.locator('[data-model="fast"]')
                    expect(row_fast).to_contain_text("Used by routing as:")
                    expect(row_fast).to_contain_text("planner")
                    expect(
                        row_fast.get_by_role(
                            "button", name="Delete model fast", exact=True
                        )
                    ).to_be_disabled()
                    assert_labeled(page)
                    dialog.get_by_role(
                        "button", name="New model", exact=True
                    ).click()
                    dialog.get_by_label("Connection").select_option("local")
                    dialog.get_by_role(
                        "button", name="Load models", exact=True
                    ).click()
                    expect(dialog).to_contain_text("3 models loaded.")
                    dialog.get_by_label("Search loaded models").fill("deep")
                    model_options = dialog.locator(
                        "#model-editor-picker option"
                    ).evaluate_all("opts => opts.map(o => o.value)")
                    assert model_options == ["", "deep-model"], model_options
                    dialog.get_by_label("Pick a loaded model").select_option(
                        "deep-model"
                    )
                    expect(dialog.get_by_label("Model id (manual entry)")).to_have_value(
                        "deep-model"
                    )
                    expect(dialog.get_by_label("Model name")).to_have_value(
                        "deep-model"
                    )
                    dialog.get_by_label("Reasoning effort (optional)").select_option(
                        "high"
                    )
                    dialog.get_by_role(
                        "button", name="Save model", exact=True
                    ).click()
                    expect(foot).to_contain_text("Model 'deep-model' saved.")
                    row_deep = dialog.locator('[data-model="deep-model"]')
                    expect(row_deep).to_be_visible()
                    expect(row_deep).to_contain_text("Not used by routing yet.")
                    row_deep.get_by_role(
                        "button", name="Test model deep-model", exact=True
                    ).click()
                    expect(row_deep).to_contain_text("is listed by the gateway")

                    # Routing: fallback preview, validation error, worker add,
                    # custom specialist override, save and preview update.
                    dialog.get_by_role(
                        "tab", name="Routing", exact=True
                    ).click()
                    expect(content).to_contain_text(
                        "Planner and 1 worker use 'fast' on local."
                    )
                    dialog.get_by_role(
                        "button", name="Remove worker slot 1", exact=True
                    ).click()
                    expect(dialog.locator(".settings-worker-row")).to_have_count(0)
                    dialog.get_by_role(
                        "button", name="Save routing", exact=True
                    ).click()
                    expect(
                        dialog.locator(".settings-banner.error")
                    ).to_contain_text(
                        "Worker pool must contain at least one model."
                    )
                    dialog.get_by_label("Worker model to add").select_option(
                        "deep-model"
                    )
                    dialog.get_by_role(
                        "button", name="Add worker", exact=True
                    ).click()
                    expect(dialog.locator(".settings-worker-row")).to_have_count(1)
                    dialog.get_by_label("Custom specialist name").fill(
                        "custom-specialist"
                    )
                    dialog.get_by_label("Custom specialist model").select_option(
                        "fast"
                    )
                    dialog.get_by_role(
                        "button", name="Add specialist", exact=True
                    ).click()
                    specialist_select = dialog.locator(
                        "#routing-specialist-custom-specialist"
                    )
                    expect(specialist_select).to_have_value("fast")
                    assert_labeled(page)
                    dialog.get_by_role(
                        "button", name="Save routing", exact=True
                    ).click()
                    expect(foot).to_contain_text("Routing saved.")
                    expect(content).to_contain_text(
                        "Planner uses 'fast' on local."
                    )
                    expect(content).to_contain_text(
                        "Custom-specialist tasks use 'fast' on local."
                    )
                    saved = json.loads(providers_path.read_text(encoding="utf-8"))
                    assert saved["routing"]["planner"] == "fast"
                    assert saved["routing"]["workers"] == ["deep-model"]
                    assert saved["routing"]["specialists"] == {
                        "custom-specialist": "fast"
                    }

                    # Unsaved routing changes are guarded on tab switch.
                    dialog.get_by_label("Worker model to add").select_option("fast")
                    dialog.get_by_role(
                        "button", name="Add worker", exact=True
                    ).click()
                    expect(dialog.locator(".settings-worker-row")).to_have_count(2)
                    dialog.get_by_role(
                        "tab", name="Safe Start", exact=True
                    ).click()
                    expect(confirm).to_be_visible()
                    confirm.get_by_role(
                        "button", name="Keep editing", exact=True
                    ).click()
                    expect(
                        dialog.get_by_role("tab", name="Routing", exact=True)
                    ).to_have_attribute("aria-selected", "true")
                    expect(dialog.locator(".settings-worker-row")).to_have_count(2)
                    dialog.get_by_role(
                        "tab", name="Safe Start", exact=True
                    ).click()
                    expect(confirm).to_be_visible()
                    confirm.get_by_role(
                        "button", name="Discard changes", exact=True
                    ).click()
                    expect(
                        dialog.get_by_role("tab", name="Safe Start", exact=True)
                    ).to_have_attribute("aria-selected", "true")

                    # Safe Start: checklist, referenced connection test,
                    # offline demo summary, copyable commands, scope warning.
                    expect(content).to_contain_text("Ready checklist")
                    expect(content.locator(".settings-checklist li.ok")).to_have_count(5)
                    safety_rows = content.locator(".settings-safety-row")
                    expect(safety_rows).to_have_count(1)
                    expect(safety_rows.first).to_contain_text("local")
                    expect(safety_rows.first).to_contain_text("Healthy")
                    assert_labeled(page)
                    safety_rows.first.get_by_role(
                        "button", name="Test connection local", exact=True
                    ).click()
                    expect(safety_rows.first).to_contain_text(
                        "connected; 3 model(s) available"
                    )
                    demo_button = content.locator("#settings-demo-button")
                    expect(demo_button).to_be_enabled()
                    demo_button.click()
                    demo_banner = content.locator(
                        ".settings-demo .settings-banner.ok"
                    )
                    expect(demo_banner).to_contain_text(
                        "Offline demo finished", timeout=30000
                    )
                    expect(demo_banner).to_contain_text("Rounds:")
                    expect(demo_banner).to_contain_text("LLM calls:")
                    expect(demo_banner).to_contain_text("Tool calls:")
                    expect(demo_banner).to_contain_text("Offline: Yes")
                    expect(demo_button).to_be_enabled()
                    expect(content).to_contain_text("lasr safety-lab --port 8766")
                    expect(content).to_contain_text("http://127.0.0.1:8766")
                    expect(content).to_contain_text(
                        'lasr hunt --target http://127.0.0.1:8766 '
                        '--goal "Recon the safety lab and record one fact"'
                    )
                    expect(content).to_contain_text(
                        "Only point LASR at hosts you are authorized to test."
                    )
                    content.get_by_role(
                        "button",
                        name="Copy lasr safety-lab --port 8766",
                        exact=True,
                    ).click()
                    expect(page.locator("#settings-foot-status")).to_have_text(
                        "Copied to clipboard."
                    )
                    copied = page.evaluate("navigator.clipboard.readText()")
                    assert copied == "lasr safety-lab --port 8766", copied

                    # Responsive: no horizontal overflow, all tabs present and
                    # usable, labels intact on every tab.
                    for width in [320, 390, 768, 1024, 1440]:
                        page.set_viewport_size({"width": width, "height": 860})
                        expect(dialog).to_be_visible()
                        tabs = nav.get_by_role("tab")
                        expect(tabs).to_have_count(4)
                        for name in [
                            "Connections",
                            "Models",
                            "Routing",
                            "Safe Start",
                        ]:
                            dialog.get_by_role(
                                "tab", name=name, exact=True
                            ).click()
                            expect(
                                dialog.get_by_role("tab", name=name, exact=True)
                            ).to_have_attribute("aria-selected", "true")
                            assert_fit(page, dialog, content, width, name)
                            for index in range(4):
                                visible = tabs.nth(index).evaluate(
                                    """(el) => {
                                      const r = el.getBoundingClientRect();
                                      const s = getComputedStyle(el);
                                      return r.width > 0 && r.height > 0 &&
                                        s.display !== "none" &&
                                        s.visibility !== "hidden";
                                    }"""
                                )
                                assert visible, (width, name, index)
                            assert_labeled(page)

                    # Keyboard close, reopen, tab order stays inside the dialog,
                    # and mode preference persists.
                    page.keyboard.press("Escape")
                    expect(dialog).to_be_hidden()
                    expect(gear).to_be_focused()
                    gear.focus()
                    page.keyboard.press("Enter")
                    expect(dialog).to_be_visible()
                    expect(content).to_be_focused()
                    page.keyboard.press("Tab")
                    inside = page.evaluate(
                        "document.getElementById('settings-dialog')"
                        ".contains(document.activeElement)"
                    )
                    assert inside is True
                    dialog.locator("#settings-mode-simple").click()
                    expect(content).to_contain_text("Quick setup")
                    assert_labeled(page)
                    prefs = page.evaluate(
                        "JSON.parse(localStorage.getItem('lasr.settings'))"
                    )
                    assert prefs["mode"] == "simple", prefs
                    page.keyboard.press("Escape")
                    expect(dialog).to_be_hidden()
                    expect(gear).to_be_focused()

                    assert not errors, errors
                    assert not remote, remote
                    print(
                        json.dumps(
                            {
                                "result": "passed",
                                "providers_version": 2,
                                "viewports": [320, 390, 768, 1024, 1440],
                                "page_errors": errors,
                                "remote_requests": remote,
                            }
                        )
                    )
                    browser.close()
            finally:
                server.close()


if __name__ == "__main__":
    check()
