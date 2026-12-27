"""CLI UX helpers: grouped top-level help, typo suggestions, and `lasr doctor`."""

from __future__ import annotations

import argparse
import difflib
import importlib.util
import json
import os
import re
import shutil
import stat
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .identity import banner as identity_banner, paint, use_color
from .local_agents import LOCAL_AGENT_NAMES

COMMAND_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Start & Setup", (
        "init", "doctor", "quickstart", "tui", "provider", "vault", "imap",
    )),
    ("Hunt & Scan", (
        "hunt", "xss", "xss-scan", "dashboard", "steer", "status", "harness",
        "launch-groups",
    )),
    ("Inspect & Deliver", (
        "sessions", "delivery", "coverage", "threat-model", "host-attention",
        "blackboard", "state-graph", "chains", "memory", "trace-search",
        "usage",
    )),
    ("Knowledge & Rules", (
        "packs", "skills", "vulnintel", "defensive-pack",
    )),
    ("Safety, Scope & Network", (
        "scope", "bundle", "opplan", "honeyguard", "egress-proxy",
        "transparent-egress", "cleanup", "waf-live", "waf-evasion",
        "mcp-client",
    )),
    ("Labs & Benchmarks", (
        "safety-demo", "safety-lab", "lab", "demo", "benchmark",
        "hunt-benchmark", "waf-bench", "lab-eval", "evaluate", "sec-ace",
        "benchmark-records", "replay", "coldgraph", "diff-identity",
        "migrations", "xss-eval", "xss-gui",
    )),
)

_INVALID_CHOICE_RE = re.compile(r"invalid choice:\s*'([^']+)'")
_UNRECOGNIZED_RE = re.compile(r"unrecognized arguments:\s*(.+)$")


def _subparser_help_map(parser: argparse.ArgumentParser) -> dict[str, str]:
    """Collect canonical command -> short help string from registered subparsers."""
    helps: dict[str, str] = {}
    parser_to_help: dict[int, tuple[str, str]] = {}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for pseudo in getattr(action, "_choices_actions", []):
                name = str(getattr(pseudo, "dest", "") or "")
                text = str(getattr(pseudo, "help", "") or "").strip()
                if name:
                    helps[name] = text
                    target = action.choices.get(name)
                    if target is not None and text:
                        parser_to_help[id(target)] = (name, text)
            for name, target in action.choices.items():
                key = str(name)
                if not helps.get(key):
                    owner = parser_to_help.get(id(target))
                    if owner is not None and owner[0] != key:
                        helps[key] = f"alias for '{owner[0]}' ({owner[1]})"
                    else:
                        helps.setdefault(key, "")
    return helps


def _truncate_help(text: str, limit: int = 68) -> str:
    clean = " ".join(text.split())
    if len(clean) <= limit:
        return clean
    cut = clean[: limit - 3].rsplit(" ", 1)[0].rstrip(",;:-")
    return (cut or clean[: limit - 3]).rstrip() + "..."


def _subcommand_parsers(
    parser: argparse.ArgumentParser,
) -> dict[str, argparse.ArgumentParser]:
    out: dict[str, argparse.ArgumentParser] = {}
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for name, subp in action.choices.items():
                if isinstance(subp, argparse.ArgumentParser):
                    out[str(name)] = subp
    return out


def _subcommand_names(parser: argparse.ArgumentParser) -> list[str]:
    names: list[str] = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            names.extend(str(name) for name in action.choices)
    return sorted(set(names))


def _option_strings(parser: argparse.ArgumentParser) -> list[str]:
    opts: list[str] = []
    for action in parser._actions:
        for opt in getattr(action, "option_strings", ()):
            opts.append(str(opt))
    return sorted(set(opts))


def format_grouped_root_help(parser: argparse.ArgumentParser,
                             *, color: bool | None = None) -> str:
    """Render clean grouped top-level help for `lasr --help`."""
    helps = _subparser_help_map(parser)
    use_ansi = use_color() if color is None else bool(color)

    def _head(text: str) -> str:
        if not use_ansi:
            return text
        return paint(paint(text, "brand"), "bold")

    def _dim(text: str) -> str:
        return paint(text, "dim") if use_ansi else text

    def _cmd(text: str) -> str:
        return paint(text, "bold") if use_ansi else text

    lines: list[str] = [
        identity_banner(color=use_ansi),
        "",
        f"{_head('Usage:')} lasr <command> [options]",
        "       lasr --version | lasr -h | lasr <command> --help",
    ]

    placed: set[str] = set()
    for section, names in COMMAND_GROUPS:
        present = [name for name in names if name in helps]
        if not present:
            continue
        lines.append("")
        lines.append(_head(f"{section}:"))
        for name in present:
            placed.add(name)
            desc = _truncate_help(helps.get(name, ""))
            lines.append(f"  {_cmd(f'{name:<20}')} {desc}")

    remaining = sorted(name for name in helps if name not in placed)
    if remaining:
        lines.append("")
        lines.append(_head("Other:"))
        for name in remaining:
            desc = _truncate_help(helps.get(name, ""))
            lines.append(f"  {_cmd(f'{name:<20}')} {desc}")

    lines.extend([
        "",
        _head("Quick Start:"),
        "  lasr doctor                       check environment, providers & packs",
        "  lasr init                         configure an LLM provider profile",
        "  lasr safety-demo                  run offline loopback demo (no network)",
        "  lasr hunt --target URL --goal G   start an evidence-verified team hunt",
        "  lasr dashboard --db lasr.db       open live ledger & approval UI",
        "",
        _dim("Tip: run 'lasr <command> --help' for grouped options and examples."),
        "",
    ])
    return "\n".join(lines)


class LasrArgumentParser(argparse.ArgumentParser):
    """ArgumentParser with grouped root help and typo suggestions."""

    def format_help(self) -> str:
        if self.prog == "lasr" and _subcommand_names(self):
            return format_grouped_root_help(self)
        return super().format_help()

    def error(self, message: str) -> Any:
        # Clean, actionable command typo suggestion instead of dumping 55 choices.
        choice_match = _INVALID_CHOICE_RE.search(message)
        subcommands = _subcommand_names(self)
        if choice_match and subcommands and self.prog == "lasr":
            bad = choice_match.group(1)
            matches = difflib.get_close_matches(bad, subcommands, n=3, cutoff=0.5)
            hint = f" Did you mean: {', '.join(matches)}?" if matches else ""
            sys.stderr.write(f"lasr: unknown command '{bad}'.{hint}\n")
            sys.stderr.write("Run 'lasr --help' to see grouped commands.\n")
            raise SystemExit(2)

        unrec = _UNRECOGNIZED_RE.search(message)
        if unrec:
            tokens = [tok for tok in unrec.group(1).split() if tok.startswith("-")]
            target_parser: argparse.ArgumentParser = self
            if self.prog == "lasr" and len(sys.argv) > 1:
                subp = _subcommand_parsers(self).get(sys.argv[1])
                if subp is not None:
                    target_parser = subp
            opts = _option_strings(target_parser)
            suggestions: list[str] = []
            for tok in tokens[:2]:
                flag = tok.split("=", 1)[0]
                close = difflib.get_close_matches(flag, opts, n=2, cutoff=0.6)
                if close:
                    suggestions.append(f"{flag} -> {', '.join(close)}")
            if suggestions:
                sys.stderr.write(f"{target_parser.prog}: error: {message}\n")
                sys.stderr.write(
                    f"Did you mean: {'; '.join(suggestions)}?\n"
                )
                sys.stderr.write(
                    f"Run '{target_parser.prog} --help' for available options.\n"
                )
                raise SystemExit(2)

        super().error(message)


def collect_doctor_report(env: dict[str, str] | None = None) -> dict[str, Any]:
    """Run offline readiness diagnostics without emitting secrets."""
    source_env = os.environ if env is None else env
    checks: list[dict[str, Any]] = []

    py_ver = ".".join(str(x) for x in sys.version_info[:3])
    checks.append({
        "id": "python",
        "status": "ok" if sys.version_info >= (3, 10) else "warn",
        "detail": f"Python {py_ver}",
    })

    # Config dir check
    cfg_dir = Path(
        source_env.get("LASR_CONFIG_DIR") or (Path.home() / ".config" / "lasr")
    )
    if cfg_dir.exists():
        try:
            mode = stat.S_IMODE(cfg_dir.stat().st_mode)
            loose = bool(mode & 0o077)
            checks.append({
                "id": "config_dir",
                "status": "warn" if loose else "ok",
                "detail": (
                    f"{cfg_dir} (mode {oct(mode)}; recommend chmod 700)"
                    if loose else f"{cfg_dir} (mode {oct(mode)})"
                ),
            })
        except OSError as exc:
            checks.append({
                "id": "config_dir", "status": "warn",
                "detail": f"{cfg_dir}: {exc}",
            })
    else:
        checks.append({
            "id": "config_dir",
            "status": "info",
            "detail": f"{cfg_dir} (not created yet; run 'lasr init')",
        })

    # Provider / local agent readiness (never print secrets)
    provider_status = "warn"
    provider_detail = "no provider configured (run 'lasr init' or set LASR_LOCAL_AGENT)"
    try:
        from .providers import ProviderStore
        store = ProviderStore(cfg_dir / "providers.json")
        profiles = store.profiles()
        default = store.default_profile()
        if default is not None:
            model = default.model or default.worker_model or "unset"
            provider_status = "ok"
            provider_detail = (
                f"default={default.name} model={model} "
                f"({len(profiles)} profile(s))"
            )
        elif source_env.get("LASR_LLM_API_KEY") and source_env.get("LASR_LLM_MODEL"):
            provider_status = "ok"
            provider_detail = f"env LASR_LLM_MODEL={source_env['LASR_LLM_MODEL']}"
        elif source_env.get("LASR_LOCAL_AGENT"):
            provider_status = "ok"
            provider_detail = f"local_agent={source_env['LASR_LOCAL_AGENT']}"
    except Exception as exc:
        provider_status = "warn"
        provider_detail = f"provider store error: {exc}"
    checks.append({
        "id": "provider", "status": provider_status, "detail": provider_detail,
    })

    found_local_agents = [
        name for name in LOCAL_AGENT_NAMES if shutil.which(name) is not None
    ]
    checks.append({
        "id": "local_agents",
        "status": "ok" if found_local_agents else "info",
        "detail": (
            ", ".join(found_local_agents)
            if found_local_agents else "none detected on PATH"
        ),
    })

    # Bundled packs integrity
    try:
        from .packs import PackLibrary
        summary = PackLibrary.load().verify()
        checks.append({
            "id": "packs",
            "status": "ok" if summary.get("ok") else "fail",
            "detail": (
                f"{summary.get('packs', 0)} packs, "
                f"{summary.get('items', 0)} items verified"
            ),
        })
    except Exception as exc:
        checks.append({
            "id": "packs", "status": "fail", "detail": str(exc),
        })

    # Optional Python extras
    optional_py = ("curl_cffi", "camoufox", "playwright")
    installed_py = [
        pkg for pkg in optional_py if importlib.util.find_spec(pkg) is not None
    ]
    missing_py = [pkg for pkg in optional_py if pkg not in installed_py]
    checks.append({
        "id": "optional_python",
        "status": "ok" if not missing_py else "info",
        "detail": (
            f"installed=[{', '.join(installed_py) or 'none'}] "
            f"missing=[{', '.join(missing_py) or 'none'}]"
        ),
    })

    # Optional external binaries
    optional_bins = ("git", "bwrap", "docker", "ffuf", "sqlmap", "rg", "nft")
    present_bins = [b for b in optional_bins if shutil.which(b) is not None]
    missing_bins = [b for b in optional_bins if b not in present_bins]
    checks.append({
        "id": "optional_tools",
        "status": "ok" if present_bins else "info",
        "detail": (
            f"found=[{', '.join(present_bins) or 'none'}] "
            f"absent=[{', '.join(missing_bins) or 'none'}]"
        ),
    })

    overall = "ok"
    if any(c["status"] == "fail" for c in checks):
        overall = "fail"
    elif any(c["status"] == "warn" for c in checks):
        overall = "warn"

    next_steps: list[str] = []
    if provider_status != "ok":
        next_steps.append("Run 'lasr init' to save an LLM provider profile.")
    next_steps.append("Run 'lasr safety-demo' to verify offline evidence flow.")
    return {
        "version": __version__,
        "status": overall,
        "checks": checks,
        "next_steps": next_steps,
    }


def run_doctor(*, json_mode: bool = False) -> int:
    """Execute `lasr doctor` and return 0 unless a critical check failed."""
    report = collect_doctor_report()
    if json_mode:
        print(json.dumps(report, indent=2))
        return 1 if report["status"] == "fail" else 0

    print(f"LASR v{report['version']} doctor")
    print("")
    badge_color = {"ok": "ok", "warn": "warn", "fail": "warn", "info": "dim"}
    for item in report["checks"]:
        status = str(item["status"])
        tag = f"[{status:<4}]"
        colored = paint(tag, badge_color.get(status, "dim"))
        print(f"  {colored} {item['id']:<16} {item['detail']}")
    if report["next_steps"]:
        print("")
        print(paint("Next steps:", "bold"))
        for step in report["next_steps"]:
            print(f"  - {step}")
    return 1 if report["status"] == "fail" else 0
