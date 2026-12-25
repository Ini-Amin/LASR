"""Tests for the katana adapter (xss_katana) with fake output."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from lasr.xss_katana import (
    KatanaConfig,
    KatanaNotFoundError,
    build_katana_command,
    feed_urls,
    find_katana,
    normalize_url,
    parse_katana_output,
    require_katana,
    run_katana,
)


def test_missing_binary_graceful_error():
    assert find_katana("katana-definitely-not-installed-xyz") is None
    with pytest.raises(KatanaNotFoundError) as excinfo:
        require_katana("katana-definitely-not-installed-xyz")
    message = str(excinfo.value)
    assert "not found" in message
    assert "--katana" in message  # tells operator how to proceed


def test_run_katana_missing_binary():
    with pytest.raises(KatanaNotFoundError):
        run_katana(["https://example.com/"],
                   config=KatanaConfig(
                       binary="katana-definitely-not-installed-xyz"))


def test_parse_jsonl_and_plain_output():
    lines = [
        json.dumps({"endpoint": "https://example.com/a?x=1",
                    "source": "https://example.com/"}),
        json.dumps({"request": {"endpoint": "https://example.com/b"}}),
        json.dumps({"url": "https://example.com/c"}),
        "https://example.com/plain",
        "not a url",
        "{broken json",
        "",
    ]
    assert parse_katana_output("\n".join(lines)) == [
        "https://example.com/a?x=1",
        "https://example.com/b",
        "https://example.com/c",
        "https://example.com/plain",
    ]


def test_normalize_url_dedup_form():
    assert normalize_url(
        "HTTPS://Example.COM:443/a?b=2&a=1#frag") == \
        "https://example.com/a?a=1&b=2"
    assert normalize_url("ftp://example.com/a") is None
    assert normalize_url("not a url") is None


def test_feed_scope_dedup_static_and_cap():
    feed = feed_urls(
        [
            "https://example.com/search?q=1",
            "https://example.com/search?q=1#other",  # duplicate
            "https://evil.example.net/search?q=1",  # out of scope
            "https://sub.example.com/page",  # wildcard scope
            "https://example.com/app.js",  # static
            "https://example.com/logo.png",  # static
            "garbage",
            "https://example.com/one",
            "https://example.com/two",  # over cap
        ],
        seeds=["https://example.com/"],
        scope_hosts=["example.com", "*.example.com"],
        max_urls=3)
    assert feed.seeds[0] == "https://example.com/"
    assert feed.discovered == [
        "https://example.com/search?q=1",
        "https://sub.example.com/page",
        "https://example.com/one",
    ]
    assert feed.stats["katana_dropped_duplicate"] == 1
    assert feed.stats["katana_dropped_out_of_scope"] == 1
    assert feed.stats["katana_dropped_static"] == 2
    assert feed.stats["katana_dropped_invalid"] == 1
    assert feed.stats["katana_dropped_over_cap"] == 1
    assert feed.stats["katana_urls_kept"] == 3


def test_feed_defaults_scope_to_seed_hosts():
    feed = feed_urls(
        ["https://example.com/a", "https://other.com/a"],
        seeds=["https://example.com/"])
    assert feed.discovered == ["https://example.com/a"]


def test_build_command_is_bounded_and_identified():
    cmd = build_katana_command(
        "/usr/bin/katana", ["https://example.com/"],
        KatanaConfig(depth=2, concurrency=3, rate_limit=7))
    assert cmd[0] == "/usr/bin/katana"
    assert "-jsonl" in cmd and "-silent" in cmd and "-jc" in cmd
    assert cmd[cmd.index("-d") + 1] == "2"
    assert cmd[cmd.index("-rl") + 1] == "7"
    assert "X-Bug-Bounty: Ini-Amin" in cmd


def test_run_katana_with_fake_runner():
    output = "\n".join([
        json.dumps({"endpoint": "https://example.com/search?q=x"}),
        json.dumps({"endpoint": "https://evil.com/"}),
    ])
    seen = {}

    def fake_runner(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["timeout"] = kwargs.get("timeout")
        return subprocess.CompletedProcess(cmd, 0, stdout=output,
                                           stderr="")

    feed = run_katana(
        ["https://example.com/"], ["example.com"],
        KatanaConfig(binary=sys.executable, timeout=42),
        runner=fake_runner)
    assert feed.discovered == ["https://example.com/search?q=x"]
    assert feed.stats["katana_timed_out"] is False
    assert seen["timeout"] == 42
    assert "-u" in seen["cmd"]


def test_run_katana_timeout_keeps_partial_output():
    def slow_runner(cmd, **kwargs):
        raise subprocess.TimeoutExpired(
            cmd, kwargs.get("timeout"),
            output=json.dumps(
                {"endpoint": "https://example.com/a"}) + "\n")

    feed = run_katana(
        ["https://example.com/"], ["example.com"],
        KatanaConfig(binary=sys.executable), runner=slow_runner)
    assert feed.discovered == ["https://example.com/a"]
    assert feed.stats["katana_timed_out"] is True
