"""Optional offline browser checks: PYTHONPATH=src python tests/dashboard_browser.py.

Requires Playwright and Chromium; no targets, providers or live agent runs.
"""

import json
import os
from pathlib import Path
import tempfile

from playwright.sync_api import sync_playwright

from dashboard_fixtures import seed_workspace
from lasr.dashboard import DashboardServer
from lasr.store import EventStore


def check():
    with tempfile.TemporaryDirectory(prefix="lasr-ui-") as tmp:
        db = Path(tmp) / "review.db"
        seed_workspace(db)
        server = DashboardServer(db, port=0).start()
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(
                    executable_path=os.environ.get("LASR_TEST_CHROMIUM") or None,
                    args=["--no-sandbox"],
                )
                context = browser.new_context(
                    viewport={"width": 1440, "height": 1000}, reduced_motion="reduce"
                )
                page = context.new_page()
                errors, posts, remote = [], [], []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.on(
                    "request",
                    lambda req: posts.append(req.url) if req.method != "GET" else None,
                )
                context.route(
                    "**/*",
                    lambda route: (
                        route.continue_()
                        if route.request.url.startswith(server.base_url + "/")
                        else (remote.append(route.request.url), route.abort())[-1]
                    ),
                )
                page.goto(server.base_url)
                page.get_by_text("Connected", exact=True).wait_for()
                assert page.locator(".agent-row").count() == 13
                assert page.locator(".activity-entry").count() > 5
                page.get_by_role(
                    "button",
                    name="Scout, Recon specialist. Session complete",
                    exact=True,
                ).click()
                assert page.locator("#heading").inner_text() == "Scout's workspace"
                assert "documentation separates" in page.locator("#view").inner_text()
                assert (
                    "The workspace should preserve"
                    not in page.locator("#view").inner_text()
                )
                page.get_by_role("button", name="Show all agents").click()
                page.get_by_role("tab", name="Findings").click()
                page.get_by_role(
                    "button", name="Inspect Refresh failures need a visible state"
                ).click()
                assert (
                    "Showing the last successful snapshot."
                    in page.locator("#details").inner_text()
                )
                page.get_by_role("tab", name="Notes").click()
                page.get_by_label("Leave a note for yourself").fill(
                    "<b>literal review note</b>"
                )
                page.get_by_role("button", name="Save note", exact=True).click()
                assert (
                    page.locator(".saved-note p").inner_text()
                    == "<b>literal review note</b>"
                )
                assert page.locator(".saved-note b").count() == 0
                page.reload()
                page.get_by_text("Connected", exact=True).wait_for()
                page.get_by_role("tab", name="Notes").click()
                assert page.locator(".saved-note").count() == 1
                page.get_by_label("Leave a note for yourself").fill(
                    "Draft survives refresh"
                )
                updates = EventStore(db)
                updates.append(
                    "hunt.note",
                    {
                        "run_id": "review-current",
                        "role": "planner",
                        "text": "Additional recorded observation.",
                    },
                )
                updates.close()
                page.get_by_role("button", name="Refresh session", exact=True).click()
                page.wait_for_timeout(250)
                assert (
                    page.get_by_label("Leave a note for yourself").input_value()
                    == "Draft survives refresh"
                )
                page.get_by_role("button", name="Session history", exact=True).click()
                page.get_by_role(
                    "button", name="Earlier documentation review", exact=False
                ).click()
                page.get_by_text("Previous session only.", exact=True).wait_for()
                page.get_by_role("tab", name="Notes").click()
                assert page.locator(".saved-note").count() == 0
                page.get_by_role("tab", name="Activity", exact=True).click()
                page.locator("#tab-activity").press("ArrowRight")
                assert (
                    page.locator("#tab-findings").get_attribute("aria-selected")
                    == "true"
                )
                page.keyboard.press("/")
                assert page.locator("#search").evaluate(
                    "node => node === document.activeElement"
                )
                page.get_by_role("button", name="Agent directory", exact=True).click()
                assert page.locator("#team-dialog").evaluate("n => n.open")
                page.keyboard.press("Escape")
                assert not page.locator("#team-dialog").evaluate("n => n.open")
                # Failed refresh explicitly labels the retained view as stale.
                page.route(
                    "**/api/workspace*",
                    lambda route: route.fulfill(status=503, body="unavailable"),
                )
                page.get_by_role("button", name="Refresh session", exact=True).click()
                page.get_by_text("Stale data", exact=True).wait_for()
                assert page.locator("#error-banner").is_visible()
                page.unroute("**/api/workspace*")
                page.get_by_role("button", name="Try again", exact=True).click()
                page.get_by_text("Connected", exact=True).wait_for()
                # Browser storage errors preserve the typed draft and never claim success.
                page.get_by_role("tab", name="Notes").click()
                page.get_by_label("Leave a note for yourself").fill("Keep this draft")
                page.evaluate(
                    "() => { Storage.prototype.setItem = () => { throw new DOMException('Full', 'QuotaExceededError'); }; }"
                )
                page.get_by_role("button", name="Save note", exact=True).click()
                assert (
                    page.get_by_label("Leave a note for yourself").input_value()
                    == "Keep this draft"
                )
                assert (
                    "could not be saved" in page.locator(".inline-error").inner_text()
                )
                # No horizontal page overflow at phone, tablet or desktop widths.
                for width in [390, 768, 1440]:
                    page.set_viewport_size({"width": width, "height": 900})
                    assert page.evaluate(
                        "document.documentElement.scrollWidth <= innerWidth"
                    ), width
                page.set_viewport_size({"width": 390, "height": 844})
                page.get_by_role("button", name="Choose an agent", exact=True).click()
                page.locator("#directory").get_by_role(
                    "button", name="Trace, Code audit specialist", exact=True
                ).click()
                page.get_by_role("button", name="Open details", exact=True).click()
                assert page.locator("#detail-dialog").evaluate("n => n.open")
                page.keyboard.press("Escape")
                assert not errors, errors
                assert not posts, posts
                assert not remote, remote
                print(
                    json.dumps(
                        {
                            "result": "passed",
                            "profiles": 13,
                            "viewports": [390, 768, 1440],
                            "page_errors": errors,
                            "writes": posts,
                            "remote_requests": remote,
                        }
                    )
                )
                browser.close()
        finally:
            server.close()


if __name__ == "__main__":
    check()
