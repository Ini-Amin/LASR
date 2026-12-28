"""Unit tests for LASR declarative multi-step HTTP probe_recipe runner."""
from __future__ import annotations

import http.server
import json
import socketserver
import threading
from pathlib import Path
from typing import Any

import pytest

from lasr.cli import build_parser
from lasr.network_guard import NetworkGuard
from lasr.probe_recipe import (
    MAX_RECIPE_STEPS,
    ProbeRecipeError,
    add_probe_recipe_parser,
    cmd_probe_recipe,
    run_probe_recipe,
)


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start_recipe_lab() -> tuple[_ThreadedHTTPServer, int]:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, payload: Any, headers: dict[str, str] | None = None) -> None:
            raw = (
                json.dumps(payload).encode("utf-8")
                if not isinstance(payload, (str, bytes))
                else (payload.encode("utf-8") if isinstance(payload, str) else payload)
            )
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            if self.path == "/api/session":
                self._send(
                    200,
                    {"data": {"auth_token": "tok-super-secret-99", "item_id": "42"}},
                    {"Set-Cookie": "sid=session-cookie-val; Path=/", "X-Trace-Tag": "trace-abc"},
                )
                return
            self._send(404, {"error": "not_found"})

        def do_GET(self) -> None:
            if self.path == "/api/items/42":
                auth = self.headers.get("Authorization") or ""
                cookie = self.headers.get("Cookie") or ""
                if auth == "Bearer tok-super-secret-99" and "sid=session-cookie-val" in cookie:
                    self._send(200, {"id": "42", "owner": "alice", "status": "active"})
                    return
                self._send(401, {"error": "unauthorized"})
                return
            self._send(404, {"error": "not_found"})

    srv = _ThreadedHTTPServer(("127.0.0.1", 0), Handler)
    port = int(srv.server_address[1])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


@pytest.fixture()
def recipe_lab():
    srv, port = _start_recipe_lab()
    try:
        yield f"http://127.0.0.1:{port}", port
    finally:
        srv.shutdown()
        srv.server_close()


def test_probe_recipe_multi_step_extraction_redaction_and_diff(recipe_lab) -> None:
    base_url, port = recipe_lab
    result = run_probe_recipe(
        steps=[
            {
                "name": "mint_session",
                "method": "POST",
                "url": f"{base_url}/api/session",
                "session_id": "alice",
                "extract": {
                    "auth_token": "json:$.data.auth_token",
                    "item_id": "json:data.item_id",
                    "trace_tag": "header:X-Trace-Tag",
                    "mint_status": "status",
                    "regex_id": r'regex:"item_id":\s*"(\d+)"',
                },
                "assert_status": [200],
            },
            {
                "name": "fetch_authed",
                "method": "GET",
                "url": f"{base_url}/api/items/{{{{item_id}}}}",
                "session_id": "alice",
                "headers": {
                    "Authorization": "Bearer {{auth_token}}",
                    "X-Client-Trace": "{trace_tag}",
                },
                "assert_status": [200],
                "assert_contains": ["alice"],
                "assert_not_contains": ["unauthorized"],
            },
            {
                "name": "fetch_unauthed",
                "method": "GET",
                "url": f"{base_url}/api/items/{{{{regex_id}}}}",
                "assert_status": [401],
            },
        ],
        comparisons=[
            {
                "name": "auth_vs_unauth",
                "baseline_step": "fetch_authed",
                "candidate_step": "fetch_unauthed",
            }
        ],
        run_scope=[f"http://127.0.0.1:{port}"],
        network_guard=NetworkGuard(allow_private=True),
    )

    assert result["steps_total"] == 3
    assert result["steps_executed"] == 3
    assert result["all_assertions_passed"] is True
    assert result["step_results"][1]["status"] == 200
    assert result["step_results"][2]["status"] == 401
    # Sensitive variable was interpolated internally for Step 2, yet redacted in output.
    assert result["extracted_vars"]["auth_token"] == "[REDACTED]"
    assert result["extracted_vars"]["item_id"] == "42"
    assert result["extracted_vars"]["trace_tag"] == "trace-abc"
    assert result["extracted_vars"]["mint_status"] == 200
    assert result["extracted_vars"]["regex_id"] == "42"
    assert len(result["comparisons"]) == 1
    assert result["comparisons"][0]["skipped"] is False
    assert result["comparisons"][0]["diff"]["status_match"] is False


def test_probe_recipe_stop_on_assertion_failure_and_observer_hook(recipe_lab) -> None:
    base_url, port = recipe_lab
    seen: list[str] = []

    def fake_observer(**kwargs: Any) -> dict[str, Any]:
        step = kwargs["step"]
        seen.append(step.name)
        return {
            "evidence_ref": f"sha256:{'a' * 64}",
            "observation": {
                "status": 403 if step.name == "s1" else 200,
                "body": '{"status":"denied"}',
                "content_type": "application/json",
                "body_sha256": "b" * 64,
                "final_url": kwargs["url"],
            },
        }

    res = run_probe_recipe(
        steps=[
            {"name": "s1", "method": "GET", "url": f"{base_url}/a", "assert_status": [200]},
            {"name": "s2", "method": "GET", "url": f"{base_url}/b", "assert_status": [200]},
        ],
        comparisons=[{"name": "c1", "baseline_step": "s1", "candidate_step": "s2"}],
        run_scope=[f"http://127.0.0.1:{port}"],
        stop_on_assertion_failure=True,
        observer=fake_observer,
    )
    assert seen == ["s1"]
    assert res["steps_executed"] == 1
    assert res["all_assertions_passed"] is False
    assert res["evidence_refs"] == [f"sha256:{'a' * 64}"]
    assert res["comparisons"][0]["skipped"] is True


def test_probe_recipe_validation_errors() -> None:
    with pytest.raises(ProbeRecipeError, match="at least 1 step"):
        run_probe_recipe(steps=[], run_scope=["https://example.com"])

    too_many = [
        {"name": f"s{i}", "method": "GET", "url": "https://example.com/"}
        for i in range(MAX_RECIPE_STEPS + 1)
    ]
    with pytest.raises(ProbeRecipeError, match="maximum"):
        run_probe_recipe(steps=too_many, run_scope=["https://example.com"])

    with pytest.raises(ProbeRecipeError, match="duplicate"):
        run_probe_recipe(
            steps=[
                {"name": "dup", "method": "GET", "url": "https://example.com/1"},
                {"name": "dup", "method": "GET", "url": "https://example.com/2"},
            ],
            run_scope=["https://example.com"],
        )

    with pytest.raises(ProbeRecipeError, match="unknown candidate_step"):
        run_probe_recipe(
            steps=[{"name": "s1", "method": "GET", "url": "https://example.com/1"}],
            comparisons=[{"baseline_step": "s1", "candidate_step": "missing"}],
            run_scope=["https://example.com"],
        )

    with pytest.raises(ProbeRecipeError, match="undefined template variable"):
        run_probe_recipe(
            steps=[{"name": "s1", "method": "GET", "url": "https://example.com/{{missing_var}}"}],
            run_scope=["https://example.com"],
        )


def test_probe_recipe_cli(recipe_lab, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base_url, _port = recipe_lab
    recipe_file = tmp_path / "recipe.json"
    recipe_file.write_text(json.dumps({
        "initial_vars": {"target_id": "42"},
        "steps": [
            {
                "name": "unauth_check",
                "method": "GET",
                "url": f"{base_url}/api/items/{{{{target_id}}}}",
                "assert_status": [401],
            }
        ],
    }), encoding="utf-8")

    import argparse
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command")
    add_probe_recipe_parser(sub)
    args = parser.parse_args([
        "probe-recipe", "--file", str(recipe_file), "--allow-private", "--json",
    ])
    cmd_probe_recipe(args)
    out = json.loads(capsys.readouterr().out)
    assert out["steps_executed"] == 1
    assert out["all_assertions_passed"] is True
    # Ensure build_parser remains importable for sanity
    assert build_parser() is not None
