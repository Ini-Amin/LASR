"""Offline UI checks for team launch, model chat, and browser screenshots.

PYTHONPATH=src LASR_TEST_CHROMIUM=/path/to/chromium python tests/dashboard_browser_interactive.py
"""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import tempfile
import time
import urllib.request

from playwright.sync_api import sync_playwright, expect

from lasr.dashboard import DashboardServer
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.store import EventStore

PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8"
    "/x8AAusB9Y9Z2Z8AAAAASUVORK5CYII="
)


def _providers(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": 2,
        "default": "test-profile",
        "connections": {
            "local": {
                "protocol": "openai",
                "base_url": "http://127.0.0.1:9/v1",
                "api_key": "",
                "api_key_env": "",
                "preset": "",
                "last_check": None,
            }
        },
        "profiles": {
            "test-profile": {
                "connection": "local",
                "model": "test-model",
                "planner_model": "test-model",
                "worker_model": "test-model",
                "reviewer_model": "test-model",
                "reasoning_effort": "",
            }
        },
        "routing": {
            "planner": "test-profile",
            "reviewer": "test-profile",
            "reviewer_enabled": False,
            "workers": ["test-profile"],
            "specialists": {},
            "fallback": "",
        },
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _factory(role, spec, timeout):
    if role == "planner":
        return ScriptedProvider(
            responses=[
                tool_call_response(
                    "add_intent",
                    {
                        "title": "Review login",
                        "instruction": "Check the login page.",
                        "reason": "Selected recon scope.",
                    },
                    call_id="p1",
                ),
                text_response("queued"),
                tool_call_response("conclude", {"summary": "done"}, call_id="p2"),
            ],
            model=spec.model,
        )
    if role == "worker":
        return ScriptedProvider(
            responses=[
                tool_call_response(
                    "add_note",
                    {"text": "login page answered", "kind": "fact"},
                    call_id="w1",
                ),
                text_response("recorded"),
            ],
            model=spec.model,
        )
    return ScriptedProvider(
        responses=[text_response("Model says: verify token rotation.")],
        model=spec.model,
    )


def _seed(db: Path) -> str:
    store = EventStore(db)
    try:
        digest = store.put_evidence(
            PNG, "image/png", run_id="ui-run", tool="browser"
        )
        store.append(
            "hunt.started",
            {
                "run_id": "ui-run",
                "goal": "Review customer portal",
                "target": "http://127.0.0.1:9",
                "mode": "team",
            },
        )
        store.append(
            "hunt.browser_action",
            {
                "run_id": "ui-run",
                "action": "screenshot",
                "role": "worker",
                "intent_id": "i1",
                "worker_id": "worker-1",
                "url": "http://127.0.0.1:9/login",
                "evidence_sha256": digest,
                "path": "screenshots/shot-1.png",
                "byte_length": len(PNG),
            },
        )
        store.append(
            "hunt.browser_action",
            {
                "run_id": "ui-run",
                "action": "goto",
                "role": "worker",
                "intent_id": "i1",
                "worker_id": "worker-1",
                "url": "http://127.0.0.1:9/login",
            },
        )
        return digest
    finally:
        store.close()


def _wait_until(predicate, timeout=15.0, interval=0.1):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    raise AssertionError("condition not met before timeout")


def check(tmp: str) -> None:
    db = Path(tmp) / "interactive.db"
    digest = _seed(db)
    providers = _providers(Path(tmp) / "providers.json")
    server = DashboardServer(
        db,
        port=0,
        providers_path=providers,
        provider_factory=_factory,
        action_timeout=5.0,
    ).start()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                executable_path=os.environ.get("LASR_TEST_CHROMIUM") or None,
                args=["--no-sandbox"],
            )
            page = browser.new_page(viewport={"width": 1440, "height": 1000})
            errors = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.goto(server.base_url + "?run_id=ui-run")
            expect(page.locator("#connection")).to_have_text("API connected")
            expect(page.locator("#composer-mode")).to_have_text("Model chat")
            expect(page.locator("#composer-caption-text")).to_contain_text(
                "configured model"
            )

            # Model chat answers through /api/chat and keeps source chips.
            page.locator("#chat-input").fill("What next?")
            page.locator("#chat-send").click()
            expect(page.locator(".chat-answer").last).to_contain_text(
                "Model says: verify token rotation."
            )
            expect(page.locator(".chat-answer").last).to_contain_text(
                "Model · test-model"
            )

            # Browser panel shows recorded screenshot and action list.
            page.locator("#details").get_by_role(
                "button", name="Open Browser", exact=True
            ).click()
            expect(page.locator("#details")).to_contain_text(
                "2 recorded actions"
            )
            expect(page.locator("#details")).to_contain_text(
                "http://127.0.0.1:9/login"
            )
            image = page.locator("#details .browser-shot img")
            expect(image).to_be_visible()
            page.wait_for_function(
                "() => { const img = document.querySelector('#details .browser-shot img');"
                " return img && img.complete && img.naturalWidth > 0; }"
            )
            assert page.locator(
                f"#details .browser-shot img[src*='{digest}']"
            ).count() == 1

            # Team builder launches a hunt with the selected specialist only.
            page.get_by_role(
                "button", name="Start a new hunt", exact=True
            ).click()
            expect(page.locator("#hunt-dialog")).to_be_visible()
            expect(page.locator("#hunt-provider-status")).to_contain_text(
                "Provider ready"
            )
            expect(page.locator("#hunt-agents input")).to_have_count(11)
            page.locator('#hunt-agents input[value="generalist"]').uncheck()
            page.locator('#hunt-agents input[value="recon"]').check()
            page.locator("#hunt-goal").fill("UI launched hunt")
            page.locator("#hunt-target").fill("http://127.0.0.1:9")
            page.locator("#hunt-workers").fill("1")
            page.locator("#hunt-rounds").fill("2")
            expect(page.locator("#hunt-submit")).to_be_enabled()
            page.locator("#hunt-submit").click()
            page.wait_for_function(
                "(old) => new URLSearchParams(location.search).get('run_id')"
                " && new URLSearchParams(location.search).get('run_id') !== old",
                arg="ui-run",
            )
            run_id = page.evaluate(
                "() => new URLSearchParams(location.search).get('run_id')"
            )
            expect(page.locator("#connection")).to_have_text("API connected")
            expect(page.locator("#error-banner")).to_be_hidden()

            def finished():
                with urllib.request.urlopen(
                    server.base_url + "/api/team", timeout=5
                ) as response:
                    team = json.load(response)
                row = next(
                    (item for item in team["recent"] if item["run_id"] == run_id),
                    None,
                )
                return row if row and row["status"] != "running" else None

            row = _wait_until(finished)
            assert row["status"] == "finished", row
            with urllib.request.urlopen(
                server.base_url + f"/api/workspace?run_id={run_id}", timeout=5
            ) as response:
                workspace = json.load(response)
            assert workspace["goal"] == "UI launched hunt"
            assert workspace["target"] == "http://127.0.0.1:9"
            assert row["agents"] == ["recon"]
            assert not errors, errors
            print(json.dumps({"result": "passed", "run_id": run_id}))
            browser.close()
    finally:
        server.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="lasr-ui-interactive-") as tmp:
        check(tmp)
