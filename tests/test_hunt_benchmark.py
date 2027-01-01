"""Hermetic tests for the local-lab hunt benchmark harness."""
from __future__ import annotations

import json
import subprocess
import sys

from urllib.parse import unquote

from lasr.benchmark_records import verify_records
from lasr.hunt_benchmark import (LAB_CONFIGS, get_lab_config,
                                 run_hunt_benchmark, run_lab_eval)
from lasr.llm import ScriptedProvider, text_response
from lasr.payloads import PayloadOutcomeStore

import threading


def test_hunt_benchmark_baseline_solves_all_cases_with_proof_level_3():
    result = run_hunt_benchmark()
    assert result["benchmark"] == "lasr-hunt-benchmark-v1"
    baseline = result["baseline"]
    assert baseline["cases"] == 4
    assert baseline["true_positives"] == 4
    assert baseline["false_positives"] == 0
    assert baseline["false_negatives"] == 0
    assert baseline["precision"] == 1.0
    assert baseline["recall"] == 1.0
    assert baseline["f1"] == 1.0
    assert baseline["proof_level_3_plus"] == 4
    assert baseline["mean_proof_level"] >= 3.0
    assert baseline["tool_calls"] > 0
    assert baseline["lab_requests"] > 0
    rows = {row["case_id"]: row for row in baseline["rows"]}
    assert set(rows) == {
        "bola_profile", "broken_access_admin", "stateful_idor",
        "reflected_xss"}
    assert rows["stateful_idor"]["lab_requests"] >= 5
    assert rows["broken_access_admin"]["findings"][0]["matched"] is True
    assert "replay_request" in rows["bola_profile"]["findings"][0]
    assert result["live"] is None


def test_reflection_without_execution_is_held(monkeypatch):
    # Even when the marker reflects verbatim, a failed/unavailable browser
    # probe must not upgrade an XSS claim to confirmed.
    from lasr.browser import BrowserTool

    def refused_probe(self, args, context):
        assert args["action"] == "xss_probe"
        return {"action": "xss_probe", "executed": False,
                "error": "browser_unavailable"}

    monkeypatch.setattr(BrowserTool, "execute", refused_probe)
    monkeypatch.setattr(BrowserTool, "close", lambda self: None)
    result = run_hunt_benchmark(case_ids=["reflected_xss"])
    baseline = result["baseline"]
    assert baseline["resolved"] == 0
    assert baseline["false_positives"] == 0
    assert baseline["false_negatives"] == 1
    assert baseline["held_total"] == 1
    assert baseline["rows"][0]["recorded_status"] == "held"


def test_hunt_benchmark_can_limit_cases_and_run_live_provider():
    provider = ScriptedProvider(
        responses=[text_response("No additional findings.")],
        model="live-test-model")
    result = run_hunt_benchmark(
        live_provider=provider, case_ids=["bola_profile"], max_steps=2)
    assert result["cases"] == 1
    assert result["baseline"]["cases"] == 1
    assert result["baseline"]["resolved"] == 1
    assert result["live"] is not None
    assert result["live"]["cases"] == 1
    assert result["live"]["rows"][0]["case_id"] == "bola_profile"
    assert result["live"]["provider_model"] == "live-test-model"
    assert len(provider.calls) == 1


def test_cli_hunt_benchmark_records_and_verifies(tmp_path):
    records = tmp_path / "bench.jsonl"
    proc = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "hunt-benchmark",
         "--case", "reflected_xss", "--record", str(records),
         "--notes", "local lab baseline"],
        check=True, capture_output=True, text=True)
    result = json.loads(proc.stdout)
    assert result["baseline"]["resolved"] == 1
    report = verify_records(records)
    assert report["valid"] is True
    assert report["records"] == 1


def test_lab_configs_cover_portswigger_juice_shop_and_dvwa():
    expected = {"portswigger_academy", "juice_shop", "dvwa"}
    assert expected <= set(LAB_CONFIGS)
    for lab_id in expected:
        config = get_lab_config(lab_id)
        assert config["lab_id"] == lab_id
        assert config["title"]
        assert config["base_url"].startswith(("http://", "https://"))
        assert config["env_var"].startswith("LASR_LAB_URL_")
        assert config["bug_classes"]
        assert config["cases"]
        for case in config["cases"]:
            assert {"case_id", "bug_class", "method", "path_template",
                    "payload", "success_signals"} <= set(case)
    assert get_lab_config("juice_shop")["base_url"].startswith("http://127.0.0.1")


def test_hunt_benchmark_persists_successful_payload_outcomes(tmp_path):
    path = tmp_path / "outcomes.jsonl"
    result = run_hunt_benchmark(
        case_ids=["reflected_xss"], outcome_path=path)
    assert result["baseline"]["resolved"] == 1
    assert result["payload_outcomes"]["path"] == str(path)
    assert result["payload_outcomes"]["recorded"] == 1
    winners = PayloadOutcomeStore(path).best_payloads(
        bug_class="xss", tech="html", waf="none")
    assert len(winners) == 1
    assert winners[0]["payload"] == "<script>alert(1)</script>"
    assert winners[0]["success"] is True
    assert "/search" in winners[0]["target"]
    assert "local hunt benchmark" in winners[0]["note"]


def test_lab_eval_runs_config_case_and_persists_outcomes(tmp_path):
    seen: list[tuple[str, str]] = []

    def fake_client(method, url, headers=None, timeout=10.0):
        seen.append((method, url))
        decoded = unquote(url)
        if "<script>alert(1)</script>" in decoded:
            return {"status": 200,
                    "body": "<html><body>You searched for "
                            "<script>alert(1)</script></body></html>"}
        return {"status": 200, "body": "<html><body>no results</body></html>"}

    path = tmp_path / "lab-outcomes.jsonl"
    result = run_lab_eval(
        "dvwa", client=fake_client, outcome_path=path,
        case_ids=["dvwa_reflected_xss"])
    assert result["benchmark"] == "lasr-lab-eval-v1"
    assert result["lab"]["lab_id"] == "dvwa"
    assert result["passed"] == 1
    row = result["cases"][0]
    assert row["case_id"] == "dvwa_reflected_xss"
    assert row["success"] is True
    assert row["outcome_recorded"] is True
    assert len(seen) == 2 and seen[0][0] == "GET"
    winners = PayloadOutcomeStore(path).best_payloads(
        bug_class="xss", tech="php", waf="none")
    assert [item["payload"] for item in winners] == ["<script>alert(1)</script>"]
    assert "dvwa" in winners[0]["note"]


def test_cli_hunt_benchmark_persists_payload_outcomes(tmp_path):
    outcomes = tmp_path / "outcomes.jsonl"
    proc = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "hunt-benchmark",
         "--case", "reflected_xss", "--outcome-store", str(outcomes)],
        check=True, capture_output=True, text=True)
    result = json.loads(proc.stdout)
    assert result["payload_outcomes"]["recorded"] == 1
    assert PayloadOutcomeStore(outcomes).best_payloads(
        bug_class="xss")[0]["payload"] == "<script>alert(1)</script>"


def test_cli_lab_eval_uses_env_url_and_persists_outcomes(tmp_path):
    import os
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlsplit

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
            value = query.get("name", [""])[0]
            body = f"<html><body>Hello {value}</body></html>".encode()
            if value == "lasrbaseline":
                body = b"<html><body>no results</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    outcomes = tmp_path / "lab-outcomes.jsonl"
    env = dict(os.environ)
    env["LASR_LAB_URL_DVWA"] = f"http://127.0.0.1:{server.server_address[1]}"
    env.pop("HTTP_PROXY", None)
    env.pop("HTTPS_PROXY", None)
    env.pop("ALL_PROXY", None)
    env.pop("http_proxy", None)
    env.pop("https_proxy", None)
    env.pop("all_proxy", None)
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "lasr.cli", "lab-eval", "--lab", "dvwa",
             "--case", "dvwa_reflected_xss", "--outcome-store", str(outcomes)],
            check=True, capture_output=True, text=True, env=env)
    finally:
        server.shutdown()
        server.server_close()
    result = json.loads(proc.stdout)
    assert result["passed"] == 1
    assert result["cases"][0]["case_id"] == "dvwa_reflected_xss"
    assert PayloadOutcomeStore(outcomes).best_payloads(
        bug_class="xss", tech="php")[0]["payload"] == "<script>alert(1)</script>"
