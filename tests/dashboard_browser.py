"""Offline UI checks using a synthetic ledger. No agents, targets or providers.

PYTHONPATH=src LASR_TEST_CHROMIUM=/path/to/chromium python tests/dashboard_browser.py
"""

import json
import os
from pathlib import Path
import tempfile

from playwright.sync_api import sync_playwright, expect
from dashboard_fixtures import seed_review
from lasr.dashboard import DashboardServer
from lasr.store import EventStore


def check_review(page, pack):
    panel = page.locator("#details")
    page.get_by_label("Ask about this report").fill("Ringkas validasi aturan")
    page.locator("#chat-send").click()
    expect(page.locator(".chat-answer").last).to_contain_text("3 of 6 candidate rules")
    page.reload()
    page.locator(".chat-answer .source-chip").last.click()
    expect(panel).to_contain_text("zero false positives in this sample")
    history = panel.get_by_label("Validation record")
    pinned = history.input_value()
    assert pinned.isdigit()
    history.select_option(index=2)
    expect(panel).to_contain_text("remain untested")

    def load_pack(data):
        panel.locator("input[type=file]").set_input_files(
            {
                "name": "fixture.json",
                "mimeType": "application/json",
                "buffer": json.dumps(data).encode(),
            }
        )

    load_pack(pack)
    expect(panel.locator(".review-item")).to_have_count(6)
    panel.get_by_label("Filter candidates").select_option("reject_fp")
    expect(panel.locator(".review-item")).to_have_count(2)
    expect(panel).to_contain_text("Matched 2 of 128")
    panel.locator(".review-breakdown").click()
    expect(panel.locator(".review-overview")).to_be_visible()
    load_pack({**pack, "run_id": "review-previous"})
    expect(panel.get_by_role("alert")).to_contain_text("different session")
    expect(panel.locator(".review-item")).to_have_count(2)
    assert "private-file-only" not in page.locator("body").text_content()
    assert "def-000000000000" not in page.evaluate("JSON.stringify(localStorage)")
    panel.get_by_role("button", name="Refresh failures need a visible state").click()
    expect(panel).to_contain_text("EVIDENCE")
    page.locator("#open-review").click()
    expect(history).to_have_value("local")
    page.locator(".chat-answer .source-chip").last.click()
    expect(history).to_have_value(pinned)
    panel.get_by_role("button", name="Observations", exact=True).click()
    panel.get_by_label("Filter observations").select_option("reference")
    expect(panel.locator(".review-item")).to_have_count(1)
    expect(panel).to_contain_text("SHA-256 reference")
    panel.locator(".review-item .review-link").click()
    expect(page.locator("#tab-activity")).to_have_attribute("aria-selected", "true")
    expect(page.locator(".activity-entry:focus")).to_contain_text("Refresh state")

    # The import is ephemeral, even when switching back to the original session.
    for name in ["Earlier documentation review", "A clearer picture of the codebase."]:
        page.locator("#session-switch").click()
        page.locator(".session-row").filter(has_text=name).click()
        expect(page.locator("#session-name")).to_have_text(name)
        page.locator("#open-review").click()
        expect(panel).not_to_contain_text("Local file loaded")
        if name.startswith("Earlier"):
            expect(panel).to_contain_text("No detection rule review")
    for width in [320, 390, 768, 981, 1440]:
        page.set_viewport_size({"width": width, "height": 844})
        page.locator("#open-review").click()
        container = "#detail-dialog" if width <= 980 else ".inspector"
        expect(page.locator(container)).to_be_visible()
        assert page.locator(container).evaluate(
            "(el)=>el.scrollWidth<=el.clientWidth"
        ), width
        if width <= 980:
            page.keyboard.press("Escape")


def check_insights(page):
    dialog = page.locator("#insights-dialog")
    nav = dialog.locator("#insights-nav")
    content = dialog.locator("#insights-content")
    page.get_by_label("Ask about this report").fill("Berapa biaya sesi ini?")
    page.locator("#chat-send").click()
    expect(page.locator(".chat-answer").last).to_contain_text("USD 1.428")
    page.reload()
    page.locator(".chat-answer .source-chip").last.click()
    expect(dialog).to_be_visible()
    expect(content).to_contain_text("74,820")
    content.get_by_label("Break down usage").select_option("models")
    expect(content).to_contain_text("review-worker")
    nav.get_by_text("System health").click()
    expect(content).to_contain_text("24 GiB")
    content.get_by_text("View health log").click()
    expect(content.locator(".ins-event")).to_have_count(1)
    content.get_by_label("Filter audit log").select_option("")
    content.get_by_text("Next", exact=True).click()
    expect(content.locator(".ins-event")).to_have_count(2)
    nav.get_by_text("Report quality").click()
    expect(content).to_contain_text("Passed")
    nav.get_by_text("Evidence index").click()
    content.get_by_label("Filter evidence").select_option("missing")
    expect(content.locator(".ins-record")).to_have_count(1)
    content.get_by_label("Filter evidence").select_option("present")
    content.get_by_text("Refresh failures need a visible state").click()
    expect(dialog).not_to_be_visible()
    expect(page.locator("#details")).to_contain_text("EVIDENCE")
    for width in [320, 390, 768, 900, 981, 1440]:
        page.set_viewport_size({"width": width, "height": 844})
        page.locator("#insights-button").click()
        for item in nav.locator("button").all():
            item.click()
            assert "null" not in content.inner_text()
            assert content.evaluate("(el)=>el.scrollWidth<=el.clientWidth"), width
        page.keyboard.press("Escape")
    page.locator("#session-switch").click()
    page.locator(".session-row").filter(has_text="Earlier documentation review").click()
    expect(page.locator("#session-name")).to_have_text("Earlier documentation review")
    page.locator("#open-insights").click()
    nav.get_by_text("Usage & cost").click()
    expect(content).to_contain_text("No usage figures")
    expect(content).not_to_contain_text("74,820")
    page.keyboard.press("Escape")
    page.locator("#session-switch").click()
    page.locator(".session-row").filter(has_text="A clearer picture").click()
    expect(page.locator("#session-name")).to_have_text(
        "A clearer picture of the codebase."
    )


def check_autonomous(page):
    dialog = page.locator("#autonomous-dialog")
    nav = dialog.locator("#autonomous-nav")
    content = dialog.locator("#autonomous-content")
    page.get_by_label("Ask about this report").fill("Tampilkan alur agent")
    page.locator("#chat-send").click()
    expect(page.locator(".chat-answer").last).to_contain_text("2 recorded tasks")
    page.reload()
    page.locator(".chat-answer .source-chip").last.click()
    expect(dialog).to_be_visible()
    expect(content).to_contain_text("Recorded flow")
    expect(content).to_contain_text("Evidence saved")
    assert not content.locator("button").evaluate_all(
        "buttons => buttons.some((button) => /start|pause|resume|assign/i.test(button.textContent))"
    )
    nav.get_by_text("Work queue").click()
    expect(content).to_contain_text("Complete")
    content.get_by_role("button", name="Details", exact=True).first.click()
    expect(content).to_contain_text("Open latest activity")
    nav.get_by_text("Checkpoints").click()
    expect(content.locator(".auto-checkpoint")).to_have_count(6)
    content.get_by_label("Filter checkpoints").select_option("finding")
    expect(content.locator(".auto-checkpoint:not([hidden])")).to_have_count(1)
    content.get_by_text("Open finding").click()
    expect(dialog).not_to_be_visible()
    expect(page.locator("#details")).to_contain_text("EVIDENCE")
    for width in [320, 390, 768, 900, 981, 1440]:
        page.set_viewport_size({"width": width, "height": 844})
        page.locator("#autonomous-button").click()
        for item in nav.locator("button").all():
            item.click()
            assert content.evaluate("(el)=>el.scrollWidth<=el.clientWidth"), width
        page.keyboard.press("Escape")
    page.locator("#session-switch").click()
    page.locator(".session-row").filter(has_text="Earlier documentation review").click()
    expect(page.locator("#session-name")).to_have_text("Earlier documentation review")
    page.locator("#open-autonomous").click()
    nav.get_by_text("Work queue").click()
    expect(content).to_contain_text("No work queue recorded")
    expect(content).not_to_contain_text("Review dashboard presentation code")
    page.keyboard.press("Escape")
    page.locator("#session-switch").click()
    page.locator(".session-row").filter(has_text="A clearer picture").click()
    expect(page.locator("#session-name")).to_have_text(
        "A clearer picture of the codebase."
    )


def check_controls(page, server, db):
    panel = page.locator("#details")
    server.control.approvals.request({
        "request_id": "req-ws",
        "tool": "write_file",
        "risk_level": "medium",
        "arguments": {"path": "notes.txt", "token": "secret-workspace-token"},
        "internal_note": "private-workspace-note",
    })
    store = EventStore(db)
    try:
        store.append("gate.approval_decision", {
            "run_id": "review-current", "request_id": "req-ws",
            "tool": "write_file", "approved": True,
            "approver": "operator", "reason": "workspace click"})
    finally:
        store.close()
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    controls_entry = page.get_by_role(
        "button", name="Open Live controls", exact=True
    )
    expect(controls_entry).to_contain_text("1 pending approval")
    controls_entry.click()
    expect(panel).to_contain_text("Live controls")
    expect(panel).to_contain_text("PENDING APPROVALS")
    expect(panel.locator(".control-card").first).to_contain_text("write_file")
    expect(panel).to_contain_text("req-ws")
    expect(panel.locator(".control-arguments")).to_contain_text("[REDACTED]")
    assert "secret-workspace-token" not in page.locator("body").text_content()
    assert "private-workspace-note" not in page.locator("body").text_content()

    # A message draft keeps value, cursor and focus across a polled change.
    steer = panel.get_by_label("Message for the running hunt")
    steer.fill("Draft survives poll")
    steer.evaluate("(el) => el.setSelectionRange(2, 5)")
    server.control.steering.submit("resume", by="tester")
    expect(panel).to_contain_text("Steering · resume", timeout=8000)
    expect(steer).to_be_focused()
    expect(steer).to_have_value("Draft survives poll")
    assert steer.evaluate("(el) => [el.selectionStart, el.selectionEnd]") == [2, 5]

    panel.get_by_role("button", name="Send steering message", exact=True).click()
    expect(panel).to_contain_text("Message queued for the running hunt.")
    expect(steer).to_have_value("")
    panel.get_by_role("button", name="Pause the running hunt", exact=True).click()
    expect(panel).to_contain_text("Pause command queued.")
    expect(panel).to_contain_text("Steering · pause")

    # An empty message is rejected client-side without a queue write.
    steer.fill("   ")
    panel.get_by_role("button", name="Send steering message", exact=True).click()
    expect(panel.get_by_role("alert")).to_contain_text(
        "Write a message before sending."
    )
    steer.fill("")

    panel.get_by_role(
        "button", name="Approve write_file request req-ws", exact=True
    ).click()
    expect(panel).to_contain_text("Approval recorded for req-ws.")
    expect(panel).to_contain_text("write_file · approved")
    expect(panel).not_to_contain_text("Request req-ws")
    assert server.control.approvals.decision("req-ws")["approved"] is True
    assert server.control.approvals.pending() == []

    server.control.approvals.request({
        "request_id": "req-deny", "tool": "shell",
        "risk_level": "high", "arguments": {"command": "id"}})
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    expect(panel).to_contain_text("Request req-deny")
    panel.get_by_role(
        "button", name="Deny shell request req-deny", exact=True
    ).click()
    expect(panel).to_contain_text("Denial recorded for req-deny.")
    expect(panel).not_to_contain_text("Request req-deny")
    assert server.control.approvals.decision("req-deny")["approved"] is False
    assert [item["command"] for item in server.control.steering.pending()] == [
        "resume", "message", "pause"
    ]

    page.set_viewport_size({"width": 390, "height": 844})
    opener = page.get_by_role("button", name="Open workspace tools", exact=True)
    opener.click()
    dialog = page.locator("#detail-dialog")
    expect(dialog).to_be_visible()
    expect(opener).to_have_attribute("aria-expanded", "true")
    expect(page.locator("#mobile-details")).to_contain_text("Live controls")
    assert dialog.evaluate(
        "(el) => el.scrollWidth <= el.clientWidth"
    )
    dialog.get_by_role(
        "button", name="Close workspace tools", exact=True
    ).click()
    expect(dialog).to_be_hidden()
    expect(opener).to_have_attribute("aria-expanded", "false")

    # A compact overlay must close when the desktop inspector returns.
    opener.click()
    expect(dialog).to_be_visible()
    dialog.get_by_role(
        "button", name="Close workspace tools", exact=True
    ).focus()
    page.set_viewport_size({"width": 1440, "height": 1000})
    expect(dialog).to_be_hidden()
    expect(page.locator(".inspector")).to_be_visible()
    expect(opener).to_be_focused()
    expect(opener).to_have_attribute("aria-expanded", "true")
    expect(opener).to_have_attribute("aria-controls", "workspace-tools")
    page.locator("#details .panel-back").click()
    expect(page.locator("#details .summary-link")).to_be_visible()


def check_reader_ux(page):
    search = page.locator("#search")
    search.fill("documentation separates")
    expect(page.locator(".task-group[open] mark").first).to_be_visible()
    search.fill("")
    expect(page.locator(".task-group[open]")).to_have_count(0)

    draft = page.locator("#chat-input")
    draft.fill("Working draft")
    draft.evaluate("(input) => input.setSelectionRange(0, input.value.length)")
    page.locator("#suggestions .suggestion").first.click()
    expect(draft).to_have_value("Working draft Summarize this report")
    page.locator("#undo-insert").click()
    expect(draft).to_have_value("Working draft")
    expect(draft).to_be_focused()
    draft.fill("")

    summary = page.locator("#details .summary-link")
    summary.focus()
    page.keyboard.press("Enter")
    expect(page.locator("#details .panel-back")).to_be_focused()
    page.keyboard.press("Enter")
    expect(summary).to_be_focused()

    collapse = page.locator("#collapse-tools")
    collapse.focus()
    page.keyboard.press("Enter")
    expect(page.locator(".inspector")).to_be_hidden()
    expect(page.locator("#open-details")).to_be_focused()
    page.keyboard.press("Enter")
    expect(page.locator(".inspector")).to_be_visible()

    page.locator("#sessions-button").click()
    choices = page.locator(".arc-check input")
    expect(choices.first).to_be_visible()
    search_box = page.locator("#session-search")
    search_y = search_box.bounding_box()["y"]
    dialog_height = page.locator("#sessions-dialog").bounding_box()["height"]
    search_box.fill("Earlier")
    expect(page.locator(".archive-row")).to_have_count(1)
    expect(page.locator("#history-range")).to_contain_text("1 match")
    assert abs(search_box.bounding_box()["y"] - search_y) < 1
    assert abs(page.locator("#sessions-dialog").bounding_box()["height"] - dialog_height) < 1
    search_box.fill("")
    expect(page.locator(".archive-row")).to_have_count(2)
    assert abs(search_box.bounding_box()["y"] - search_y) < 1
    expect(page.locator("#history-compare")).to_be_disabled()
    assert page.locator("#history-compare").evaluate(
        "(el) => getComputedStyle(el).backgroundColor"
    ) == "rgb(35, 35, 38)"
    choices.nth(0).check()
    choices.nth(1).check()
    expect(page.locator("#history-compare")).to_be_enabled()
    assert page.locator("#history-compare").evaluate(
        "(el) => getComputedStyle(el).backgroundColor"
    ) == "rgb(160, 229, 206)"
    picks = page.locator(".history-pick span")
    expect(picks).to_have_count(2)
    names = picks.all_text_contents()
    page.keyboard.press("Escape")
    page.locator("#sessions-button").click()
    expect(picks).to_have_text(names)
    page.locator("#history-compare").click()
    expect(page.locator("#report-title")).to_have_text("Compare summaries")
    page.locator("#report-swap").click()
    page.keyboard.press("Escape")
    expect(picks).to_have_text(names[::-1])
    page.locator(".pick-remove").first.click()
    expect(picks).to_have_count(1)
    expect(page.locator("#history-compare")).to_be_disabled()
    page.locator("#history-clear").click()
    page.keyboard.press("Escape")

    for width, height in [(320, 568), (844, 390)]:
        page.set_viewport_size({"width": width, "height": height})
        toggle = page.locator("#intro-toggle")
        expect(toggle).to_be_visible()
        expect(page.locator("#session-heading")).to_be_hidden()
        toggle.click()
        expect(page.locator("#session-heading")).to_be_visible()
        toggle.click()
    page.set_viewport_size({"width": 1440, "height": 1000})


def check_mission_workspace(page):
    modes = page.locator(".experience-switch")
    expect(modes.get_by_role("button", name="Pentest", exact=True)).to_have_attribute(
        "aria-pressed", "true"
    )
    expect(page.locator("#experience-label")).to_have_text("PENTEST WORKSPACE")
    expect(page.locator("#open-review")).to_be_hidden()
    expect(page.locator("#details")).not_to_contain_text("Defense review")
    expect(page.locator("#suggestions")).not_to_contain_text("Review detection rules")
    modes.get_by_role("button", name="Plan", exact=True).click()
    expect(page.locator("#experience-label")).to_have_text("PLAN WORKSPACE")
    expect(modes.get_by_role("button", name="Plan", exact=True)).to_have_attribute(
        "aria-pressed", "true"
    )
    modes.get_by_role("button", name="Defense", exact=True).click()
    expect(page.locator("#experience-label")).to_have_text("DEFENSE WORKSPACE")
    for width in [1351, 1440]:
        page.set_viewport_size({"width": width, "height": 900})
        switch = modes.bounding_box()
        actions = page.locator(".top-actions").bounding_box()
        assert switch["x"] + switch["width"] <= actions["x"], width
    expect(page.locator("#open-review")).to_be_visible()
    expect(page.locator("#details")).to_contain_text("Defense review")
    page.locator("#open-review").click()
    modes.get_by_role("button", name="Plan", exact=True).click()
    expect(page.locator("#open-review")).to_be_hidden()
    page.locator("#details").get_by_role(
        "button", name="Open Assessment plan", exact=True
    ).click()
    expect(page.locator("#details")).to_contain_text("ASSESSMENT PLAN")
    page.locator("#details .tool-tabs").get_by_role("button", name="Browser", exact=True).click()
    expect(page.locator("#details")).to_contain_text("No browser recording connected.")
    page.locator("#details .tool-tabs").get_by_role("button", name="Files", exact=True).click()
    expect(page.locator("#details")).to_contain_text("SAVED REPORT FILES")
    modes.get_by_role("button", name="Pentest", exact=True).click()
    expect(page.locator("#experience-label")).to_have_text("PENTEST WORKSPACE")


def check_long_goal(tmp):
    db = Path(tmp) / "long-goal.db"
    store = EventStore(db)
    try:
        store.append(
            "hunt.started",
            {
                "run_id": "long-run",
                "goal": (
                    "Hunt the EZVIZ Bug Bounty program on YesWeHack "
                    "(https://yeswehack.com/programs/ezviz-bug-bounty-program). "
                    "Focus on public web/API surfaces in scope: api.ezvizlife.com, "
                    "open.ys7.com, www.ezviz.com. Only test your own accounts/devices; "
                    "no scanners or high-traffic tools; keep request rate low."
                ),
                "target": "https://www.ezviz.com",
            },
        )
        store.append("hunt.summary", {"run_id": "long-run", "status": "finished"})
    finally:
        store.close()
    server = DashboardServer(db, port=0).start()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path=os.environ.get("LASR_TEST_CHROMIUM") or None,
                args=["--no-sandbox"],
            )
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            page.goto(server.base_url)
            title = "Hunt the EZVIZ Bug Bounty program on YesWeHack"
            expect(page.locator("#heading")).to_have_text(title)
            expect(page.locator("#session-name")).to_have_text(title)
            expect(page.locator("#session-switch")).to_have_accessible_name(
                f"Select session {title}"
            )
            for width in [
                320, 390, 600, 601, 700, 701, 980, 981, 1024, 1200, 1201, 1350, 1351, 1440
            ]:
                page.set_viewport_size({"width": width, "height": 900})
                expect(page.locator("#search")).to_be_visible()
                for row in [".tabs", ".workspace-toolbar", "#suggestions"]:
                    assert page.locator(row).evaluate(
                        "(el) => el.scrollWidth <= el.clientWidth + 1"
                    ), (row, width)
                if width <= 700:
                    expect(page.locator("#connection")).to_be_visible()
                    expect(page.locator("#connection")).to_have_text("API connected")
                    connection_box = page.locator("#connection").bounding_box()
                    assert connection_box and connection_box["width"] >= 5, width
                    page.locator("#search").focus()
                    expect(page.locator("#search")).to_be_focused()
                    expect(page.locator("#suggestions .suggestion").first).to_be_visible()
                    summary = page.locator("#suggestions .suggestion").first
                    expect(summary).to_have_accessible_name("Summary")
                    summary.click()
                    expect(page.locator("#chat-input")).to_have_value(
                        "Summarize this report"
                    )
                assert page.locator("#heading").bounding_box()["height"] <= 100, width
                assert (
                    page.locator("#session-name").bounding_box()["width"] >= 60
                ), width
                assert page.evaluate(
                    "document.documentElement.scrollWidth <= innerWidth"
                ), width
            browser.close()
    finally:
        server.close()

def check_populated_archive(tmp):
    db = Path(tmp) / "populated-archive.db"
    store = EventStore(db)
    try:
        for index in range(7):
            store.append(
                "hunt.started",
                {
                    "run_id": f"archive-{index}",
                    "goal": f"Historical review {index}",
                },
            )
            store.append(
                "hunt.summary",
                {"run_id": f"archive-{index}", "status": "finished"},
            )
    finally:
        store.close()
    server = DashboardServer(db, port=0).start()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path=os.environ.get("LASR_TEST_CHROMIUM") or None,
                args=["--no-sandbox"],
            )
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(server.base_url)
            expect(page.locator("#connection")).to_have_text("API connected")
            page.get_by_role("button", name="Session history", exact=True).click()
            expect(page.locator(".archive-row")).to_have_count(5)
            expect(page.locator("#history-range")).to_have_text("1–5 of 7 sessions")
            expect(page.locator("#history-page")).to_have_text("Page 1 of 2")
            search = page.locator("#session-search")
            search_y = search.bounding_box()["y"]
            dialog_height = page.locator("#sessions-dialog").bounding_box()["height"]
            search.fill("Historical review 0")
            expect(page.locator(".archive-row")).to_have_count(1)
            expect(page.locator("#sessions-list")).to_contain_text(
                "Historical review 0"
            )
            expect(page.locator("#history-range")).to_contain_text("1 match")
            assert abs(search.bounding_box()["y"] - search_y) < 1
            assert abs(
                page.locator("#sessions-dialog").bounding_box()["height"]
                - dialog_height
            ) < 1
            search.fill("nothing matches this")
            expect(page.locator("#sessions-list")).to_contain_text(
                "No sessions match this search across all 7 sessions."
            )
            assert abs(search.bounding_box()["y"] - search_y) < 1

            # Short screens use the dialog's own scrollbar; controls must not
            # slide sideways when filtering removes that scrollbar.
            page.set_viewport_size({"width": 900, "height": 420})
            search.fill("")
            expect(page.locator(".archive-row")).to_have_count(5)
            assert page.locator("#sessions-dialog").evaluate(
                "(el) => el.scrollHeight > el.clientHeight"
            )
            short_x = search.bounding_box()["x"]
            search.fill("Historical review 0")
            expect(page.locator(".archive-row")).to_have_count(1)
            assert page.locator("#sessions-dialog").evaluate(
                "(el) => el.scrollHeight <= el.clientHeight"
            )
            assert abs(search.bounding_box()["x"] - short_x) < 1
            search.fill("")
            expect(page.locator(".archive-row")).to_have_count(5)
            assert abs(search.bounding_box()["x"] - short_x) < 1
            page.set_viewport_size({"width": 1280, "height": 800})

            page.locator("#history-next").click()
            expect(page.locator(".archive-row")).to_have_count(2)
            expect(page.locator("#history-range")).to_have_text("6–7 of 7 sessions")
            expect(page.locator("#history-page")).to_have_text("Page 2 of 2")
            page.locator(".arc-check input").first.check()
            expect(page.locator("#history-picks")).to_be_visible()
            expect(page.locator("#history-selection")).to_have_text("1 of 2 selected")
            page.set_viewport_size({"width": 390, "height": 844})
            expect(search).to_be_visible()
            assert page.locator("#sessions-dialog").evaluate(
                "(el) => el.scrollWidth <= el.clientWidth"
            )
            assert not errors, errors
            browser.close()
    finally:
        server.close()

def check_empty_archive(tmp):
    server = DashboardServer(Path(tmp) / "empty-archive.db", port=0).start()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path=os.environ.get("LASR_TEST_CHROMIUM") or None,
                args=["--no-sandbox"],
            )
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(server.base_url)
            expect(page.locator("#connection")).to_have_text("API connected")
            expect(page.locator("#details .terminal-preview-label")).to_have_text(
                "Terminal · no session selected"
            )
            expect(page.locator("#details")).not_to_contain_text("recorded session")
            page.get_by_role("button", name="Agent directory", exact=True).click()
            expect(page.locator(".directory-card")).to_have_count(13)
            expect(page.locator("#all-agents")).to_contain_text("0 activity records")
            assert page.locator("#all-agents").get_attribute("title").startswith(
                "No session selected"
            )
            page.keyboard.press("Escape")
            page.get_by_role("button", name="Session history", exact=True).click()
            expect(page.locator("#sessions-list")).to_contain_text(
                "No saved sessions yet."
            )
            expect(page.locator("#history-pager")).to_be_hidden()
            expect(page.locator("#history-footer")).to_be_hidden()
            expect(page.locator("#history-range")).to_have_text("0 sessions")
            page.locator("#session-search").fill("anything")
            expect(page.locator("#sessions-list")).to_contain_text(
                "No saved sessions yet."
            )
            expect(page.locator("#sessions-list")).not_to_contain_text(
                "No sessions match"
            )
            expect(page.locator("#history-pager")).to_be_hidden()
            expect(page.locator("#history-footer")).to_be_hidden()
            assert not errors, errors
            browser.close()
    finally:
        server.close()

def check():
    with tempfile.TemporaryDirectory(prefix="lasr-ui-") as tmp:
        db = Path(tmp) / "review.db"
        pack = seed_review(db, insights=True)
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
                errors, writes, remote = [], [], []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.on(
                    "request",
                    lambda req: writes.append(req.url) if req.method != "GET" else None,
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
                expect(page.locator("#connection")).to_have_text("API connected")
                expect(page.locator("#tab-chat")).to_have_attribute(
                    "aria-selected", "true"
                )
                expect(page.locator("#view-caption")).to_contain_text("Grouped by task")
                assert page.locator(".directory-card").count() == 13
                assert page.locator(".task-group").count() == 2
                check_reader_ux(page)
                page.locator(".task-group summary").filter(
                    has_text="Map the supplied documentation"
                ).click()
                assert (
                    "documentation separates"
                    in page.locator(".task-group[open]").inner_text()
                )

                check_mission_workspace(page)

                # A real local question/answer, source inspection and durable history.
                page.get_by_label("Ask about this report").fill("Show the evidence")
                page.get_by_role(
                    "button", name="Send report question", exact=True
                ).click()
                expect(page.locator(".chat-answer")).to_contain_text(
                    "Showing the last successful snapshot."
                )
                page.locator(".chat-answer .source-chip").click()
                expect(page.locator("#details")).to_contain_text("EVIDENCE")
                page.reload()
                expect(page.locator(".chat-question")).to_have_text("Show the evidence")
                expect(page.locator("#connection")).to_have_text("API connected")

                # Graph uses actual relationships and has keyboard-selectable nodes.
                page.get_by_role(
                    "button", name="Open Exploration graph", exact=True
                ).click()
                graph_node = page.locator("#details").get_by_role(
                    "button",
                    name="intent: Review dashboard presentation code",
                    exact=True,
                )
                graph_node.focus()
                graph_node.press("Enter")
                expect(graph_node).to_be_focused()
                expect(page.locator("#details .graph-node-detail")).to_contain_text(
                    "depends_on"
                )
                page.locator("#details").get_by_role(
                    "button", name="Terminal", exact=True
                ).click()
                expect(page.locator("#details")).to_contain_text(
                    "4 of 4 tool events shown"
                )
                page.locator("#details").get_by_role(
                    "button", name="Browser", exact=True
                ).click()
                expect(page.locator("#details")).to_contain_text(
                    "No browser recording connected."
                )

                # Specialist selection scopes records and answers, then restores the team.
                page.get_by_role("button", name="Agent directory", exact=True).click()
                page.locator("#directory").get_by_role(
                    "button", name="Scout, Recon specialist", exact=True
                ).click()
                expect(page.locator("#heading")).to_have_text("Scout's workspace")
                expect(page.locator(".chat-question")).to_have_count(0)
                page.get_by_label("Ask about this report").fill("findings")
                page.get_by_role(
                    "button", name="Send report question", exact=True
                ).click()
                expect(page.locator(".chat-answer").last).to_contain_text(
                    "No findings are recorded"
                )
                page.get_by_role("button", name="Show all agents", exact=False).click()

                # Draft and cursor survive a changed snapshot without losing chat history.
                page.get_by_label("Ask about this report").fill(
                    "Draft survives refresh"
                )
                updates = EventStore(db)
                try:
                    updates.append(
                        "hunt.note",
                        {
                            "run_id": "review-current",
                            "role": "reviewer",
                            "text": "Fresh recorded observation.",
                        },
                    )
                finally:
                    updates.close()
                page.get_by_role("button", name="Refresh session", exact=True).click()
                expect(page.locator("#view")).to_contain_text(
                    "Fresh recorded observation."
                )
                expect(page.get_by_label("Ask about this report")).to_have_value(
                    "Draft survives refresh"
                )
                page.get_by_role("button", name="Session history", exact=True).click()
                page.locator(".session-row").filter(
                    has_text="Earlier documentation review"
                ).click()
                expect(page.locator("#view")).to_contain_text("Previous session only.")
                assert page.locator(".chat-question").count() == 0
                expect(page.get_by_label("Ask about this report")).to_have_value("")
                page.get_by_role("button", name="Session history", exact=True).click()
                page.locator(".session-row").filter(
                    has_text="A clearer picture of the codebase."
                ).click()
                expect(page.get_by_label("Ask about this report")).to_have_value(
                    "Draft survives refresh"
                )
                assert page.locator(".chat-question").count() == 2

                # Previous note feature still works and notes are separate from chat.
                page.get_by_role("tab", name="Notes", exact=True).click()
                page.get_by_label("Leave a note for yourself").fill("Saved review note")
                page.locator('[data-experience-mode="plan"]').click()
                expect(page.locator("#tab-notes")).to_have_attribute(
                    "aria-selected", "true"
                )
                expect(page.locator("#review-note")).to_have_value("Saved review note")
                expect(page.locator("#composer-wrap")).to_be_hidden()
                page.locator("#search").fill("unrelated filter")
                page.get_by_role("button", name="Save note", exact=True).click()
                expect(page.locator("#search")).to_have_value("")
                expect(page.locator("#announcement")).to_contain_text("Filter cleared")
                expect(page.locator(".saved-note")).to_contain_text("Saved review note")
                page.reload()
                expect(page.locator("#tab-notes")).to_have_attribute(
                    "aria-selected", "true"
                )
                expect(page.locator('[data-experience-mode="plan"]')).to_have_attribute(
                    "aria-pressed", "true"
                )
                expect(page.locator(".saved-note")).to_contain_text("Saved review note")
                page.get_by_role("tab", name="Conversation", exact=True).click()

                # A failed refresh marks retained data, and recovery restores connection.
                page.route(
                    "**/api/workspace*",
                    lambda route: route.fulfill(status=503, body="unavailable"),
                )
                page.get_by_role("button", name="Refresh session", exact=True).click()
                expect(page.locator("#connection")).to_have_text("Stale data")
                expect(page.locator("#error-banner")).to_be_visible()
                page.unroute("**/api/workspace*")
                page.get_by_role("button", name="Try again", exact=True).click()
                expect(page.locator("#connection")).to_have_text("API connected")

                # Storage failure keeps the draft and doesn't add a fake answer.
                page.get_by_label("Ask about this report").fill(
                    "Draft survives refresh"
                )
                page.evaluate(
                    "() => { Storage.prototype.setItem = () => { throw new DOMException('Full','QuotaExceededError'); }; }"
                )
                page.get_by_role(
                    "button", name="Send report question", exact=True
                ).click()
                expect(page.locator("#chat-error")).to_contain_text(
                    "could not be saved"
                )
                expect(page.get_by_label("Ask about this report")).to_have_value(
                    "Draft survives refresh"
                )
                assert page.locator(".chat-question").count() == 2
                page.reload()
                expect(page.locator("#connection")).to_have_text("API connected")

                check_review(page, pack)
                check_insights(page)
                check_autonomous(page)
                page.reload()
                expect(page.locator("#connection")).to_have_text("API connected")
                assert not writes, writes
                check_controls(page, server, db)
                assert len(writes) == 4, writes
                assert all(
                    url.startswith(server.base_url + "/api/steer")
                    or url.startswith(server.base_url + "/api/approvals/")
                    for url in writes
                ), writes
                control_writes = list(writes)
                writes.clear()

                # Mobile and tablet keep panels in a dialog with no horizontal overflow.
                for width in [390, 768, 1440]:
                    page.set_viewport_size({"width": width, "height": 900})
                    assert page.evaluate(
                        "document.documentElement.scrollWidth <= innerWidth"
                    ), width
                page.set_viewport_size({"width": 390, "height": 844})
                page.get_by_role(
                    "button", name="Open workspace tools", exact=True
                ).click()
                expect(page.locator("#detail-dialog")).to_be_visible()
                page.locator("#mobile-details").get_by_role(
                    "button", name="Open Exploration graph", exact=True
                ).click()
                assert page.locator("#mobile-details .graph-canvas").count() == 1
                page.keyboard.press("Escape")
                page.get_by_role("button", name="Agent directory", exact=True).click()
                page.locator("#directory").get_by_role(
                    "button", name="Trace, Code audit specialist", exact=True
                ).click()
                expect(page.locator("#heading")).to_have_text("Trace's workspace")
                assert page.evaluate(
                    "document.documentElement.scrollWidth <= innerWidth"
                )
                page.get_by_role("tab", name="Conversation", exact=True).focus()
                page.keyboard.press("ArrowRight")
                expect(page.locator("#tab-activity")).to_have_attribute(
                    "aria-selected", "true"
                )

                expect(page.locator("#view-caption")).to_contain_text("in time order")

                # Corrupt history must not be silently overwritten.
                page.evaluate(
                    "localStorage.setItem('lasr:report-chat:v1:review-current','invalid-json')"
                )
                page.get_by_role("tab", name="Conversation", exact=True).click()
                page.get_by_label("Ask about this report").fill(
                    "Keep corrupted history intact"
                )
                page.get_by_role(
                    "button", name="Send report question", exact=True
                ).click()
                expect(page.locator("#chat-error")).to_contain_text("could not be read")
                assert (
                    page.evaluate(
                        "localStorage.getItem('lasr:report-chat:v1:review-current')"
                    )
                    == "invalid-json"
                )
                assert not errors, errors
                assert not writes, writes
                assert not remote, remote
                assert [item["command"] for item in server.control.steering.pending()] == [
                    "resume", "message", "pause"
                ]
                print(
                    json.dumps(
                        {
                            "result": "passed",
                            "profiles": 13,
                            "viewports": [320, 390, 768, 900, 981, 1440],
                            "page_errors": errors,
                            "writes": control_writes,
                            "remote_requests": remote,
                        }
                    )
                )
                browser.close()
        finally:
            server.close()
        check_long_goal(tmp)
        check_populated_archive(tmp)
        check_empty_archive(tmp)


if __name__ == "__main__":
    check()
