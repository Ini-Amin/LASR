"""Katana crawler adapter for the deterministic XSS scanner.

Katana (ProjectDiscovery) is an external binary; LASR does not bundle
it. This module checks for the binary, runs it with bounded flags,
parses its JSONL (or plain) output, and feeds scope-checked,
deduplicated URLs back as scanner seeds / crawl frontier entries.

Coordinator wiring (not done here, other lanes own the scanner
parser)::

    from .xss_katana import (add_katana_arguments,
                             katana_config_from_args, run_katana,
                             KatanaNotFoundError)
    add_katana_arguments(scan_parser)         # --katana, --katana-*
    # in cmd_xss_scan, before building XssScanConfig:
    if args.katana:
        try:
            feed = run_katana(seeds, scope_hosts,
                              katana_config_from_args(args))
        except KatanaNotFoundError as exc:
            print(str(exc), file=sys.stderr); return 2
        seeds = feed.seeds        # original seeds first, then katana
        print(f"katana: {feed.stats}", file=sys.stderr)

Safety rails: katana gets the identification header, a depth /
concurrency / rate cap, and a hard subprocess timeout. Every URL it
returns is re-checked against the explicit host allowlist here,
regardless of katana's own scope flags, and static assets are
dropped before they can cost scanner requests.
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .tools_base import HuntScope

STATIC_EXTENSIONS = {
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".webp", ".avif", ".woff", ".woff2", ".ttf", ".otf",
    ".eot", ".pdf", ".zip", ".gz", ".tar", ".mp3", ".mp4", ".webm",
    ".mov", ".xml", ".txt", ".map",
}
INSTALL_HINT = (
    "katana binary not found. Install it (https://github.com/"
    "projectdiscovery/katana) or pass --katana-bin <path>; "
    "the scan itself does not need katana, drop --katana to crawl "
    "with the built-in crawler only.")


class KatanaNotFoundError(RuntimeError):
    """Raised when --katana is requested but no binary is available."""


class KatanaRunError(RuntimeError):
    """Raised when katana runs but produces no usable output."""


@dataclass
class KatanaConfig:
    binary: str = ""  # explicit path; empty means PATH lookup
    depth: int = 3
    concurrency: int = 5
    rate_limit: int = 20  # requests per second, katana side
    timeout: float = 300.0  # hard subprocess timeout, seconds
    js_crawl: bool = True
    max_urls: int = 500
    identify: tuple[str, str] = ("X-Bug-Bounty", "Ini-Amin")
    extra_args: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        self.depth = max(1, min(10, int(self.depth)))
        self.concurrency = max(1, min(50, int(self.concurrency)))
        self.rate_limit = max(1, int(self.rate_limit))
        self.max_urls = max(0, int(self.max_urls))
        self.timeout = max(1.0, float(self.timeout))


@dataclass
class KatanaFeed:
    seeds: list[str] = field(default_factory=list)
    discovered: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)


def find_katana(binary: str = "") -> str | None:
    """Resolve the katana binary path, or None when unavailable."""
    if binary:
        return shutil.which(binary) or (
            binary if _is_executable(binary) else None)
    return shutil.which("katana")


def _is_executable(path: str) -> bool:
    import os
    return os.path.isfile(path) and os.access(path, os.X_OK)


def require_katana(binary: str = "") -> str:
    found = find_katana(binary)
    if not found:
        raise KatanaNotFoundError(INSTALL_HINT)
    return found


def build_katana_command(binary: str, seeds: Iterable[str],
                         config: KatanaConfig) -> list[str]:
    """Bounded katana argv. Scope is re-checked on output, so the
    field-scope flag is a courtesy, not the enforcement."""
    cmd = [binary]
    for seed in seeds:
        cmd += ["-u", str(seed)]
    cmd += [
        "-silent",
        "-jsonl",
        "-d", str(config.depth),
        "-c", str(config.concurrency),
        "-rl", str(config.rate_limit),
        "-timeout", "10",
        "-retry", "1",
        "-fs", "fqdn",
        "-H", f"{config.identify[0]}: {config.identify[1]}",
    ]
    if config.js_crawl:
        cmd.append("-jc")
    cmd += list(config.extra_args)
    return cmd


def parse_katana_output(text: str) -> list[str]:
    """URLs from katana JSONL or plain-line output, order preserved."""
    urls: list[str] = []
    for line in str(text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("{"):
            try:
                record = json.loads(line)
            except ValueError:
                continue
            url = _url_from_record(record)
            if url:
                urls.append(url)
        elif line.startswith(("http://", "https://")):
            urls.append(line.split()[0])
    return urls


def _url_from_record(record: Any) -> str:
    if not isinstance(record, dict):
        return ""
    for key in ("endpoint", "url"):
        value = record.get(key)
        if isinstance(value, str) and value.startswith(
                ("http://", "https://")):
            return value
    request = record.get("request")
    if isinstance(request, dict):
        return _url_from_record(request)
    return ""


def normalize_url(url: str) -> str | None:
    """Canonical form for dedup: lower scheme/host, drop fragment,
    sort query pairs, drop default ports."""
    try:
        parts = urlsplit(str(url).strip())
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    host = parts.hostname.lower()
    port = parts.port
    netloc = host
    if port and not ((parts.scheme == "http" and port == 80)
                     or (parts.scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    query = urlencode(sorted(parse_qsl(parts.query,
                                       keep_blank_values=True)))
    return urlunsplit((parts.scheme, netloc, parts.path or "/",
                       query, ""))


def feed_urls(urls: Iterable[str], *, seeds: Iterable[str] = (),
              scope_hosts: Iterable[str] = (),
              scope: HuntScope | None = None,
              max_urls: int = 500) -> KatanaFeed:
    """Scope-check and dedup katana URLs into a scanner seed list.

    Original seeds always come first and are never dropped by the
    cap. Discovered URLs must be in scope, non-static, and new.
    """
    seed_list = [s for s in (normalize_url(u) for u in seeds) if s]
    if scope is None:
        hosts = list(scope_hosts) or [
            urlsplit(s).hostname or "" for s in seed_list]
        scope = HuntScope.build(scope=hosts)
    seen = set(seed_list)
    discovered: list[str] = []
    stats = {"katana_urls_seen": 0, "katana_urls_kept": 0,
             "katana_dropped_out_of_scope": 0,
             "katana_dropped_duplicate": 0,
             "katana_dropped_static": 0,
             "katana_dropped_invalid": 0,
             "katana_dropped_over_cap": 0}
    for raw in urls:
        stats["katana_urls_seen"] += 1
        url = normalize_url(raw)
        if url is None:
            stats["katana_dropped_invalid"] += 1
            continue
        if url in seen:
            stats["katana_dropped_duplicate"] += 1
            continue
        if not scope.allows(urlsplit(url).hostname):
            stats["katana_dropped_out_of_scope"] += 1
            continue
        path = urlsplit(url).path.lower()
        if any(path.endswith(ext) for ext in STATIC_EXTENSIONS):
            stats["katana_dropped_static"] += 1
            continue
        if len(discovered) >= max_urls:
            stats["katana_dropped_over_cap"] += 1
            continue
        seen.add(url)
        discovered.append(url)
    stats["katana_urls_kept"] = len(discovered)
    return KatanaFeed(seeds=seed_list + discovered,
                      discovered=discovered, stats=stats)


def run_katana(seeds: Iterable[str], scope_hosts: Iterable[str] = (),
               config: KatanaConfig | None = None, *,
               runner: Callable[..., Any] | None = None) -> KatanaFeed:
    """Run katana over the seeds and return the scope-checked feed.

    Raises KatanaNotFoundError with an install hint when the binary
    is missing, KatanaRunError when it produces nothing usable.
    A timeout keeps whatever partial output was captured.
    """
    config = config or KatanaConfig()
    seed_list = [str(s) for s in seeds]
    binary = require_katana(config.binary)
    cmd = build_katana_command(binary, seed_list, config)
    run = runner or subprocess.run
    timed_out = False
    try:
        proc = run(cmd, capture_output=True, text=True,
                   timeout=config.timeout)
        stdout = proc.stdout or ""
        returncode = proc.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout = exc.stdout.decode() if isinstance(
            exc.stdout, bytes) else (exc.stdout or "")
        returncode = None
    urls = parse_katana_output(stdout)
    if not urls and returncode not in (0, None):
        raise KatanaRunError(
            f"katana exited {returncode} with no URLs; "
            "check the seed URL and katana version")
    feed = feed_urls(urls, seeds=seed_list, scope_hosts=scope_hosts,
                     max_urls=config.max_urls)
    feed.stats["katana_binary"] = binary
    feed.stats["katana_timed_out"] = timed_out
    feed.stats["katana_returncode"] = returncode
    return feed


# ---------------------------------------------------------------------------
# Coordinator CLI wiring helpers
# ---------------------------------------------------------------------------

def add_katana_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--katana", action="store_true",
        help="discover extra seed URLs with the external katana "
             "crawler before scanning (binary must be installed; "
             "output is scope-checked and deduplicated)")
    parser.add_argument("--katana-bin", default="",
                        help="path to the katana binary "
                             "(default: PATH lookup)")
    parser.add_argument("--katana-depth", type=int, default=3)
    parser.add_argument("--katana-max-urls", type=int, default=500,
                        help="cap on katana URLs fed to the scanner")
    parser.add_argument("--katana-timeout", type=float, default=300.0,
                        help="hard katana subprocess timeout, seconds")


def katana_config_from_args(args: argparse.Namespace) -> KatanaConfig:
    return KatanaConfig(
        binary=str(getattr(args, "katana_bin", "") or ""),
        depth=int(getattr(args, "katana_depth", 3)),
        max_urls=int(getattr(args, "katana_max_urls", 500)),
        timeout=float(getattr(args, "katana_timeout", 300.0)))
