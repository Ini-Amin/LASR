"""Hermetic tests for the loopback safety lab and offline beginner path."""
from __future__ import annotations

import json
import subprocess
import sys
import urllib.request

import pytest

from lasr.safety_lab import SafetyLab, run_safety_demo


def test_safety_lab_rejects_non_loopback_bind():
    with pytest.raises(ValueError):
        SafetyLab(host="example.com")


def test_safety_lab_endpoints_are_harmless_and_recorded():
    with SafetyLab() as lab:
        base = lab.base_url
        assert base.startswith("http://127.0.0.1:")
        with urllib.request.urlopen(base + "/health") as response:
            assert json.loads(response.read())["ok"] is True
        with urllib.request.urlopen(base + "/robots.txt") as response:
            assert b"Disallow: /admin" in response.read()
        with urllib.request.urlopen(base + "/search?q=lasr") as response:
            assert b"Results for: lasr" in response.read()
        with urllib.request.urlopen(base + "/api/users?id=2") as response:
            assert json.loads(response.read())["role"] == "admin"
        with urllib.request.urlopen(base + "/admin") as response:
            assert b"no login required" in response.read()
        with urllib.request.urlopen(base + "/headers") as response:
            echoed = json.loads(response.read())
            assert "User-Agent" in echoed
        request = urllib.request.Request(base + "/echo", data=b"hello",
                                         method="POST")
        with urllib.request.urlopen(request) as response:
            assert response.read() == b"hello"
        assert len(lab.requests) == 7
        assert any(item["path"] == "/search?q=lasr" for item in lab.requests)
        assert SafetyLab.scenarios()


def test_offline_safety_demo_runs_without_network(tmp_path):
    result = run_safety_demo(tmp_path / "demo.db", tmp_path / "ws")
    assert result["offline"] is True
    assert result["safety_lab"] is True
    assert result["status"] == "finished"
    assert result["lab_requests"] >= 2
    assert result["facts"] >= 1
    assert result["scenarios"]


def test_cli_safety_demo_and_quickstart(tmp_path):
    db = tmp_path / "cli-demo.db"
    demo = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "safety-demo", "--db", str(db),
         "--workspace", str(tmp_path / "ws")],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    payload = json.loads(demo.stdout)
    assert payload["offline"] is True and payload["status"] == "finished"
    quick = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "quickstart"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert "lasr safety-demo" in quick.stdout
    assert "lasr hunt --resume RUN_ID" in quick.stdout
