"""CLI UX helpers: grouped help, completions, pretty views, doctor, report, explain."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import difflib
import importlib.util
import json
import os
import re
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .identity import COLORS, banner as identity_banner, paint, use_color
from .local_agents import LOCAL_AGENT_NAMES
from .output import terminal_safe

COMMAND_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Start & Setup", (
        "init", "doctor", "quickstart", "tui", "provider", "vault", "imap",
        "completion",
    )),
    ("Hunt & Scan", (
        "hunt", "campaign", "replay-matrix", "write-restore-check",
        "race-check", "workflow-check",
        "probe-recipe", "auth-audit", "compliance-audit", "hygiene-audit",
        "exploit", "asset-graph", "oob", "attack-catalog",
        "source-audit", "match-components", "schema-audit", "graphql-audit", "cache-audit",
        "js-audit", "ws-observe", "xss", "xss-scan", "captcha", "dashboard",
        "steer", "status", "harness", "launch-groups",
    )),
    ("Inspect & Deliver", (
        "sessions", "report", "poc-package", "delivery", "triage",
        "diff-oracle", "surface-diff", "correlate-leads", "access-graph",
        "coverage", "threat-model", "host-attention", "blackboard",
        "state-graph", "chains", "memory", "trace-search", "usage", "soak",
    )),
    ("Knowledge & Rules", (
        "research", "lessons", "packs", "skills", "vulnintel", "defensive-pack",
    )),
    ("Safety, Scope & Network", (
        "scope", "kill-switch", "bundle", "opplan", "honeyguard", "egress-proxy",
        "transparent-egress", "cleanup", "waf-live", "waf-evasion",
        "mcp-client",
    )),
    ("Labs & Benchmarks", (
        "safety-demo", "safety-lab", "lab", "demo", "benchmark",
        "benchmark-access",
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

    # Display / headed capture readiness
    display_env = source_env.get("DISPLAY") or source_env.get("WAYLAND_DISPLAY") or ""
    if sys.platform.startswith("linux"):
        checks.append({
            "id": "headed_capture",
            "status": "ok" if display_env else "info",
            "detail": (
                f"display={display_env} (headed 'lasr sessions capture' & manual_login ready)"
                if display_env
                else "no DISPLAY/WAYLAND_DISPLAY set (headed capture needs GUI display or xvfb-run; "
                     "use --wait-for-host/--no-stdin in background shells)"
            ),
        })

    # Camoufox & Python 3.15 Base85 compatibility check
    py_version_info = sys.version_info
    has_camoufox = importlib.util.find_spec("camoufox") is not None
    if has_camoufox:
        try:
            from .browser import _ensure_b85_compat
            _ensure_b85_compat()
            import base64 as _b64
            shim_active = bool(getattr(_b64.b85decode, "_lasr_compat", False))
            compat_note = (
                f"camoufox installed; Python {py_version_info.major}.{py_version_info.minor} "
                f"base85_compat_shim={'active' if shim_active else 'inactive'}"
            )
            checks.append({
                "id": "camoufox_compat",
                "status": "ok" if (py_version_info < (3, 15) or shim_active) else "warn",
                "detail": compat_note,
            })
        except Exception as exc:
            checks.append({
                "id": "camoufox_compat",
                "status": "warn",
                "detail": f"camoufox installed but compatibility probe failed: {exc}",
            })
    else:
        checks.append({
            "id": "camoufox_compat",
            "status": "info",
            "detail": "camoufox not installed (install with pip install 'lasr-prototype[browser]' && camoufox fetch)",
        })

    # Mailbox vault aliases check (names only, never prints credentials)
    vault_path_str = source_env.get("LASR_MAILBOX_VAULT") or str(cfg_dir / "vault.json")
    vault_path = Path(vault_path_str).expanduser()
    if vault_path.is_file():
        try:
            raw_v = json.loads(vault_path.read_text(encoding="utf-8"))
            aliases = sorted(
                k for k in (raw_v.get("mailboxes") or raw_v or {}).keys()
                if isinstance(k, str) and k not in ("version", "schema_version")
            ) if isinstance(raw_v, dict) else []
            checks.append({
                "id": "mailbox_aliases",
                "status": "ok" if aliases else "info",
                "detail": (
                    f"{len(aliases)} alias(es) in {vault_path}: {', '.join(aliases[:10])}"
                    if aliases else f"vault found at {vault_path} (no mailbox aliases configured)"
                ),
            })
        except Exception as exc:
            checks.append({
                "id": "mailbox_aliases",
                "status": "warn",
                "detail": f"{vault_path}: unreadable ({exc})",
            })
    else:
        checks.append({
            "id": "mailbox_aliases",
            "status": "info",
            "detail": f"no mailbox vault at {vault_path}",
        })

    # Harness MCP build & toolset readiness
    try:
        from .harness import runtime_build_info
        from .harness_mcp import TOOLS as MCP_TOOLS
        binfo = runtime_build_info()
        checks.append({
            "id": "harness_mcp",
            "status": "ok",
            "detail": (
                f"{len(MCP_TOOLS)} tools available "
                f"(version={binfo.get('lasr_version')}, "
                f"commit={binfo.get('git_commit')})"
            ),
        })
    except Exception as exc:
        checks.append({
            "id": "harness_mcp", "status": "warn", "detail": str(exc),
        })

    # Host agent skill freshness check (if ~/.agents/skills/lasr-hunter exists)
    skill_path = Path.home() / ".agents" / "skills" / "lasr-hunter" / "SKILL.md"
    if skill_path.is_file():
        try:
            stext = skill_path.read_text(encoding="utf-8", errors="replace")
            stale_reasons: list[str] = []
            if "GET/HEAD only" in stext or "GET/HEAD, GET/HEAD" in stext:
                stale_reasons.append("GET/HEAD-only guidance")
            if "payload_lookup" not in stext or "compose_payload" not in stext:
                stale_reasons.append("missing payload_lookup/compose_payload guidance")
            try:
                from .host_agents import bundled_host_prompt
                bundled = bundled_host_prompt("antigravity/SKILL.md")
                if stext != bundled:
                    stale_reasons.append("differs from the bundled prompt")
            except Exception:
                bundled = None
            if stale_reasons:
                checks.append({
                    "id": "hunter_skill",
                    "status": "warn",
                    "detail": (
                        f"{skill_path} is stale ({'; '.join(stale_reasons)}); "
                        "run `lasr skills sync` to refresh the host-agent prompts"),
                })
            else:
                checks.append({
                    "id": "hunter_skill",
                    "status": "ok",
                    "detail": f"{skill_path} synced with current harness capabilities",
                })
        except OSError as exc:
            checks.append({
                "id": "hunter_skill", "status": "warn", "detail": str(exc),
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


# ---------------------------------------------------------------------------
# Shared private file output & color-aware formatting helpers
# ---------------------------------------------------------------------------

SUPPORTED_SHELLS: tuple[str, ...] = ("bash", "zsh", "fish")
_ANSI_RE = re.compile(r"\033\[[0-9;]*m")
_SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")


def write_private_text(path: str | Path, content: str) -> Path:
    """Atomically write ``content`` to ``path`` with mode 0600."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", dir=str(destination.parent),
    )
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, destination)
        os.chmod(destination, 0o600)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return destination


def _resolve_color(color: bool | None) -> bool:
    return use_color() if color is None else bool(color)


def _ansi(text: str, *styles: str, color: bool) -> str:
    if not color or not styles:
        return text
    prefix = "".join(COLORS[style] for style in styles if style in COLORS)
    return f"{prefix}{text}{COLORS['reset']}" if prefix else text


def _visible_len(text: str) -> int:
    return len(_ANSI_RE.sub("", text))


def _pad_cell(text: str, width: int, *, right: bool = False) -> str:
    pad = max(0, width - _visible_len(text))
    return (" " * pad + text) if right else (text + " " * pad)


def _badge(label: str, *, color: bool) -> str:
    raw = str(label or "unknown").strip() or "unknown"
    lowered = raw.lower()
    tag = f"[{raw.upper()}]"
    if lowered in {
        "finished", "ok", "confirmed", "pass", "passed", "done", "upheld",
        "active", "valid",
    }:
        return _ansi(tag, "ok", "bold", color=color)
    if lowered in {"running", "pending", "held", "warn", "warning", "downgrade_held"}:
        return _ansi(tag, "warn", "bold", color=color)
    if lowered in {
        "error", "fail", "failed", "blocked", "interrupted", "timeout",
        "rejected", "reject", "suspected_decoy", "degraded", "expired",
        "not_yet_valid", "off", "disabled",
    } or lowered.startswith("budget"):
        return _ansi(tag, "warn", "bold", color=color)
    return _ansi(tag, "dim", color=color)


def _format_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    *,
    right_align: set[int] | None = None,
    color: bool = False,
    indent: str = "  ",
) -> list[str]:
    align_right = right_align or set()
    widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            if idx < len(widths):
                widths[idx] = max(widths[idx], _visible_len(str(cell)))
    lines: list[str] = []
    head_cells = [
        _ansi(
            _pad_cell(str(header), widths[idx], right=(idx in align_right)),
            "bold",
            color=color,
        )
        for idx, header in enumerate(headers)
    ]
    lines.append(indent + "  ".join(head_cells).rstrip())
    sep_cells = ["-" * widths[idx] for idx in range(len(headers))]
    lines.append(indent + _ansi("  ".join(sep_cells), "dim", color=color))
    for row in rows:
        padded = [
            _pad_cell(
                str(row[idx]) if idx < len(row) else "",
                widths[idx],
                right=(idx in align_right),
            )
            for idx in range(len(headers))
        ]
        lines.append(indent + "  ".join(padded).rstrip())
    return lines


def _parse_iso_datetime(value: str) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _format_timestamp(raw: Any) -> str:
    if raw is None or raw == "":
        return "-"
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        try:
            dt = datetime.fromtimestamp(float(raw), tz=timezone.utc)
            return dt.strftime("%Y-%m-%d %H:%M:%SZ")
        except (OSError, OverflowError, ValueError):
            return str(raw)
    parsed = _parse_iso_datetime(str(raw))
    if parsed is not None:
        return parsed.strftime("%Y-%m-%d %H:%M:%SZ")
    return terminal_safe(str(raw))


def _format_elapsed(seconds: Any) -> str:
    if seconds is None or isinstance(seconds, bool):
        return "-"
    try:
        total = float(seconds)
    except (TypeError, ValueError):
        return "-"
    if total < 0:
        return "-"
    if total < 60:
        return f"{total:.1f}s"
    mins, secs = divmod(int(round(total)), 60)
    hours, mins = divmod(mins, 60)
    if hours > 0:
        return f"{hours}h {mins:02d}m {secs:02d}s"
    return f"{mins}m {secs:02d}s"


def _format_usd(amount: Any) -> str:
    try:
        val = float(amount or 0.0)
    except (TypeError, ValueError):
        return "$0.0000"
    if 0.0 < abs(val) < 0.0001:
        return f"${val:.6f}"
    return f"${val:.4f}"


def _truncate_text(text: str, limit: int = 56) -> str:
    clean = " ".join(terminal_safe(text).split())
    if len(clean) <= limit:
        return clean
    return clean[: max(1, limit - 3)].rstrip() + "..."


# ---------------------------------------------------------------------------
# Dynamic shell completion generation (`lasr completion {bash,zsh,fish}`)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _OptionSpec:
    flags: tuple[str, ...]
    help: str
    choices: tuple[str, ...]
    takes_arg: bool


@dataclass(frozen=True)
class _ParserSpec:
    path: str
    options: tuple[_OptionSpec, ...]
    positional_choices: tuple[str, ...]
    subcommands: tuple[tuple[str, str, "_ParserSpec"], ...]


def _extract_parser_spec(
    parser: argparse.ArgumentParser,
    path: str = "",
) -> _ParserSpec:
    options: list[_OptionSpec] = []
    seen_flags: set[tuple[str, ...]] = set()
    positional_choices: list[str] = []
    sub_action: argparse._SubParsersAction[Any] | None = None

    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            sub_action = action
            continue
        if action.help is argparse.SUPPRESS:
            continue
        opts = tuple(str(opt) for opt in getattr(action, "option_strings", ()))
        choices = tuple(str(c) for c in (getattr(action, "choices", None) or ()))
        if not opts:
            for ch in choices:
                if ch not in positional_choices:
                    positional_choices.append(ch)
            continue
        if opts in seen_flags:
            continue
        seen_flags.add(opts)
        takes_arg = (
            getattr(action, "nargs", None) != 0
            and not isinstance(
                action,
                (argparse._StoreConstAction, argparse._HelpAction, argparse._VersionAction),
            )
        )
        help_text = " ".join(str(getattr(action, "help", "") or "").split())
        options.append(_OptionSpec(
            flags=opts,
            help=help_text,
            choices=choices,
            takes_arg=takes_arg,
        ))

    subcommands: list[tuple[str, str, _ParserSpec]] = []
    if sub_action is not None:
        helps = _subparser_help_map(parser)
        for name in sorted(sub_action.choices):
            sub_parser = sub_action.choices[name]
            if not isinstance(sub_parser, argparse.ArgumentParser):
                continue
            child_path = f"{path}/{name}" if path else name
            subcommands.append((
                str(name),
                helps.get(str(name), ""),
                _extract_parser_spec(sub_parser, child_path),
            ))

    return _ParserSpec(
        path=path,
        options=tuple(options),
        positional_choices=tuple(positional_choices),
        subcommands=tuple(subcommands),
    )


def _walk_specs(spec: _ParserSpec) -> list[_ParserSpec]:
    out = [spec]
    for _name, _help, child in spec.subcommands:
        out.extend(_walk_specs(child))
    return out


def _bash_single_quote(text: str) -> str:
    return "'" + text.replace("'", "'\"'\"'") + "'"


def _generate_bash_completion(root: _ParserSpec) -> str:
    nodes = _walk_specs(root)
    transition_blocks: list[str] = []
    takes_arg_blocks: list[str] = []
    choice_blocks: list[str] = []
    complete_cases: list[str] = []

    for node in nodes:
        if node.subcommands:
            names_pat = "|".join(name for name, _h, _c in node.subcommands)
            prefix = f"{node.path}/" if node.path else ""
            transition_blocks.append(
                f'        "{node.path}")\n'
                f'            case "$word" in\n'
                f'                {names_pat}) path="{prefix}$word" ;;\n'
                f'            esac\n'
                f'            ;;'
            )

        arg_flags: list[str] = []
        flag_choice_cases: list[str] = []
        for opt in node.options:
            if opt.takes_arg:
                arg_flags.extend(opt.flags)
            if opt.choices:
                flag_pat = "|".join(opt.flags)
                choice_words = " ".join(opt.choices)
                flag_choice_cases.append(
                    f'                {flag_pat}) '
                    f'printf "%s" {_bash_single_quote(choice_words)}; return 0 ;;'
                )
        if arg_flags:
            pat = "|".join(sorted(set(arg_flags)))
            takes_arg_blocks.append(
                f'        "{node.path}")\n'
                f'            case "$flag" in\n'
                f'                {pat}) return 0 ;;\n'
                f'            esac\n'
                f'            ;;'
            )
        if flag_choice_cases:
            choice_blocks.append(
                f'        "{node.path}")\n'
                f'            case "$flag" in\n'
                + "\n".join(flag_choice_cases)
                + '\n            esac\n'
                '            ;;'
            )

        all_flags = " ".join(
            sorted({flag for opt in node.options for flag in opt.flags})
        )
        sub_words = " ".join(name for name, _h, _c in node.subcommands)
        pos_words = " ".join(node.positional_choices)
        if node.subcommands:
            body = (
                f'if [[ "$cur" == -* ]]; then\n'
                f'                COMPREPLY=( $(compgen -W {_bash_single_quote(all_flags)} -- "$cur") )\n'
                f'            else\n'
                f'                COMPREPLY=( $(compgen -W {_bash_single_quote(sub_words)} -- "$cur") )\n'
                f'            fi'
            )
        elif node.positional_choices:
            body = (
                f'if [[ "$cur" == -* ]]; then\n'
                f'                COMPREPLY=( $(compgen -W {_bash_single_quote(all_flags)} -- "$cur") )\n'
                f'            else\n'
                f'                COMPREPLY=( $(compgen -W {_bash_single_quote(pos_words)} -- "$cur") )\n'
                f'            fi'
            )
        else:
            body = (
                f'COMPREPLY=( $(compgen -W {_bash_single_quote(all_flags)} -- "$cur") )'
            )
        complete_cases.append(f'        "{node.path}")\n            {body}\n            ;;')

    lines = [
        "# Bash completion for lasr (generated dynamically)",
        "",
        "_lasr_takes_arg() {",
        '    local path="$1" flag="$2"',
        '    case "$path" in',
        *takes_arg_blocks,
        "        *) ;;",
        "    esac",
        "    return 1",
        "}",
        "",
        "_lasr_flag_choices() {",
        '    local path="$1" flag="$2"',
        '    case "$path" in',
        *choice_blocks,
        "        *) ;;",
        "    esac",
        "    return 1",
        "}",
        "",
        "_lasr_completions() {",
        '    local cur prev path word i',
        '    COMPREPLY=()',
        '    cur="${COMP_WORDS[COMP_CWORD]}"',
        '    prev=""',
        '    if (( COMP_CWORD > 0 )); then',
        '        prev="${COMP_WORDS[COMP_CWORD-1]}"',
        '    fi',
        '    path=""',
        '    i=1',
        '    while (( i < COMP_CWORD )); do',
        '        word="${COMP_WORDS[i]}"',
        '        if [[ "$word" == -* ]]; then',
        '            if [[ "$word" != *=* ]] && _lasr_takes_arg "$path" "$word"; then',
        '                ((i += 2))',
        '                continue',
        '            fi',
        '            ((i++))',
        '            continue',
        '        fi',
        '        case "$path" in',
        *transition_blocks,
        '            *) ;;',
        '        esac',
        '        ((i++))',
        '    done',
        '    local choices',
        '    if choices="$(_lasr_flag_choices "$path" "$prev" 2>/dev/null)" && [[ -n "$choices" ]]; then',
        '        COMPREPLY=( $(compgen -W "$choices" -- "$cur") )',
        '        return 0',
        '    fi',
        '    case "$path" in',
        *complete_cases,
        '        *) ;;',
        '    esac',
        '    return 0',
        "}",
        "",
        "complete -o bashdefault -o default -F _lasr_completions lasr",
        "",
    ]
    return "\n".join(lines)


def _zsh_escape_single(text: str) -> str:
    return text.replace("'", "'\\''")


def _zsh_escape_desc(text: str) -> str:
    cleaned = " ".join(text.split())
    return (
        cleaned.replace("\\", "\\\\")
        .replace(":", "\\:")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("'", "'\\''")
    )


def _zsh_fn_name(path: str) -> str:
    if not path:
        return "_lasr"
    return "_lasr_cmd_" + re.sub(r"[^a-zA-Z0-9_]", "_", path)


def _zsh_opt_specs(options: Sequence[_OptionSpec]) -> list[str]:
    specs: list[str] = []
    for opt in options:
        desc = _zsh_escape_desc(_truncate_help(opt.help, 72) or "option")
        suffix = ""
        if opt.takes_arg:
            if opt.choices:
                choice_list = " ".join(opt.choices)
                suffix = f":value:({choice_list})"
            else:
                suffix = ":value:_files"
        if len(opt.flags) == 1:
            flag = opt.flags[0]
            specs.append(f"'{flag}[{desc}]{suffix}'")
        else:
            joined = ",".join(opt.flags)
            excl = " ".join(opt.flags)
            specs.append(f"'({excl})'{{{joined}}}'[{desc}]{suffix}'")
    return specs


def _generate_zsh_completion(root: _ParserSpec) -> str:
    nodes = _walk_specs(root)
    lines: list[str] = [
        "#compdef lasr",
        "# Zsh completion for lasr (generated dynamically)",
        "",
    ]
    for node in reversed(nodes):
        fn_name = _zsh_fn_name(node.path)
        opt_specs = _zsh_opt_specs(node.options)
        if node.subcommands:
            cmd_entries = [
                f"'{_zsh_escape_single(name)}:{_zsh_escape_desc(_truncate_help(desc, 72) or name)}'"
                for name, desc, _child in node.subcommands
            ]
            arg_label = "command" if not node.path else "subcommand"
            lines.append(f"{fn_name}() {{")
            lines.append("    local context state state_descr line")
            lines.append("    typeset -A opt_args")
            lines.append(f"    local -a _{fn_name}_cmds")
            lines.append(f"    _{fn_name}_cmds=(")
            for entry in cmd_entries:
                lines.append(f"        {entry}")
            lines.append("    )")
            lines.append("    _arguments -C \\")
            for spec_line in opt_specs:
                lines.append(f"        {spec_line} \\")
            lines.append(f"        '1:{arg_label}:->cmd' \\")
            lines.append("        '*::arg:->args'")
            lines.append('    case "$state" in')
            lines.append("        cmd)")
            lines.append(
                f"            _describe -t commands 'lasr {arg_label}' _{fn_name}_cmds"
            )
            lines.append("            ;;")
            lines.append("        args)")
            lines.append('            case "$line[1]" in')
            for name, _desc, child in node.subcommands:
                child_fn = _zsh_fn_name(child.path)
                lines.append(f"                {name}) {child_fn} ;;")
            lines.append("            esac")
            lines.append("            ;;")
            lines.append("    esac")
            lines.append("}")
            lines.append("")
        else:
            lines.append(f"{fn_name}() {{")
            pos_arg = []
            if node.positional_choices:
                pos_list = " ".join(node.positional_choices)
                pos_arg.append(f"'1:argument:({pos_list})'")
            all_args = [*opt_specs, *pos_arg]
            if all_args:
                lines.append("    _arguments \\")
                for idx, spec_line in enumerate(all_args):
                    cont = " \\" if idx < len(all_args) - 1 else ""
                    lines.append(f"        {spec_line}{cont}")
            else:
                lines.append("    _files")
            lines.append("}")
            lines.append("")

    lines.extend([
        'if [ "${funcstack[1]:-}" = "_lasr" ]; then',
        '    _lasr "$@"',
        "elif command -v compdef >/dev/null 2>&1; then",
        "    compdef _lasr lasr",
        "fi",
        "",
    ])
    return "\n".join(lines)


def _fish_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("'", "\\'")


def _generate_fish_completion(root: _ParserSpec) -> str:
    nodes = _walk_specs(root)
    transitions: list[str] = []
    for node in nodes:
        if node.subcommands:
            names = " ".join(name for name, _h, _c in node.subcommands)
            prefix = f"{node.path}/" if node.path else ""
            transitions.append(
                f"            case '{node.path}'\n"
                f"                if contains -- $tok {names}\n"
                f"                    set cmd_path '{prefix}'\"$tok\"\n"
                f"                end"
            )

    lines: list[str] = [
        "# Fish completion for lasr (generated dynamically)",
        "complete -c lasr -e",
        "",
        "function __lasr_cmd_path",
        "    set -l tokens (commandline -opc)",
        "    set -e tokens[1]",
        "    set -l cmd_path ''",
        "    for tok in $tokens",
        "        if string match -q -- '-*' $tok",
        "            continue",
        "        end",
        "        switch $cmd_path",
        *transitions,
        "        end",
        "    end",
        "    echo $cmd_path",
        "end",
        "",
        "function __lasr_is_path",
        '    test (__lasr_cmd_path) = "$argv[1]"',
        "end",
        "",
    ]

    for node in nodes:
        cond = f"__lasr_is_path '{node.path}'"
        for name, desc, _child in node.subcommands:
            escaped_desc = _fish_escape(_truncate_help(desc, 72) or name)
            lines.append(
                f"complete -c lasr -f -n \"{cond}\" "
                f"-a '{_fish_escape(name)}' -d '{escaped_desc}'"
            )
        for choice in node.positional_choices:
            lines.append(
                f"complete -c lasr -f -n \"{cond}\" "
                f"-a '{_fish_escape(choice)}' -d '{_fish_escape(choice)}'"
            )
        for opt in node.options:
            parts = [f'complete -c lasr -n "{cond}"']
            short_flag = next(
                (f[1:] for f in opt.flags if len(f) == 2 and f.startswith("-")),
                "",
            )
            long_flags = [f[2:] for f in opt.flags if f.startswith("--")]
            if short_flag:
                parts.append(f"-s {short_flag}")
            if long_flags:
                parts.append(f"-l {long_flags[0]}")
            if opt.takes_arg:
                if opt.choices:
                    parts.append("-x")
                    parts.append(f"-a '{_fish_escape(' '.join(opt.choices))}'")
                else:
                    parts.append("-r")
            if opt.help:
                parts.append(f"-d '{_fish_escape(_truncate_help(opt.help, 72))}'")
            lines.append(" ".join(parts))
            # Register secondary long aliases (e.g., --dry-run, --no-*) cleanly.
            for extra_long in long_flags[1:]:
                alias_parts = [f'complete -c lasr -n "{cond}"', f"-l {extra_long}"]
                if opt.takes_arg:
                    if opt.choices:
                        alias_parts.append("-x")
                        alias_parts.append(
                            f"-a '{_fish_escape(' '.join(opt.choices))}'"
                        )
                    else:
                        alias_parts.append("-r")
                if opt.help:
                    alias_parts.append(
                        f"-d '{_fish_escape(_truncate_help(opt.help, 72))}'"
                    )
                lines.append(" ".join(alias_parts))

    lines.append("")
    return "\n".join(lines)


def generate_completion(parser: argparse.ArgumentParser, shell: str) -> str:
    """Generate a shell completion script dynamically from ``parser``."""
    target = str(shell or "").strip().lower()
    if target not in SUPPORTED_SHELLS:
        raise ValueError(
            f"unsupported shell {shell!r}; choose from: {', '.join(SUPPORTED_SHELLS)}"
        )
    spec = _extract_parser_spec(parser)
    if target == "bash":
        return _generate_bash_completion(spec)
    if target == "zsh":
        return _generate_zsh_completion(spec)
    return _generate_fish_completion(spec)


# ---------------------------------------------------------------------------
# `lasr report --format summary` terminal table renderer
# ---------------------------------------------------------------------------

def format_report_summary(
    delivery: dict[str, Any],
    completeness: Any = None,
    *,
    color: bool | None = None,
) -> str:
    """Render a crisp, color-aware terminal summary table from a delivery dict."""
    use_ansi = _resolve_color(color)
    run_id = terminal_safe(str(delivery.get("run_id") or "(none)"))
    status = str(delivery.get("status") or "unknown")
    target = terminal_safe(str(delivery.get("target") or "-"))
    goal = _truncate_text(str(delivery.get("goal") or "-"), 80)
    generated = _format_timestamp(delivery.get("generated_at"))

    findings = [f for f in (delivery.get("findings") or []) if isinstance(f, dict)]
    held = [f for f in (delivery.get("held_findings") or []) if isinstance(f, dict)]
    proof = delivery.get("proof_summary") or {}
    reviewer = delivery.get("reviewer") or {}
    verdicts = reviewer.get("verdicts") or {}
    rejected_count = max(
        int(verdicts.get("reject") or 0),
        sum(
            1 for item in held
            if str(item.get("reviewer_verdict") or "").lower() == "reject"
        ),
    )

    coverage = delivery.get("coverage") or {}
    cov_text = "-"
    if coverage:
        covered = int(coverage.get("covered") or 0)
        cells = int(coverage.get("cells") or 0)
        ratio = float(coverage.get("coverage_ratio") or 0.0)
        cov_text = f"{covered}/{cells} ({ratio * 100:.1f}%)"

    comp_text = "-"
    if completeness is not None:
        passed = bool(getattr(completeness, "passed", False))
        score = float(getattr(completeness, "score", 0.0) or 0.0)
        comp_badge = _badge("pass" if passed else "fail", color=use_ansi)
        comp_text = f"{comp_badge} ({score:.2f})"

    lines: list[str] = [
        f"{_ansi('LASR Report', 'brand', 'bold', color=use_ansi)}  "
        f"{_ansi(run_id, 'bold', color=use_ansi)}  "
        f"{_badge(status, color=use_ansi)}",
        "",
        f"  {'Target:':<14} {target}",
        f"  {'Goal:':<14} {goal}",
        f"  {'Generated:':<14} {generated}",
        f"  {'Coverage:':<14} {cov_text}",
        f"  {'Completeness:':<14} {comp_text}",
        "",
        _ansi("Counts:", "brand", "bold", color=use_ansi),
        (
            f"  Confirmed: {len(findings)}   "
            f"Held: {len(held)}   "
            f"Rejected: {rejected_count}   "
            f"Verified (L3+): {int(proof.get('verified_confirmed') or 0)}   "
            f"Upheld (L4): {int(proof.get('reviewed_upheld') or 0)}"
        ),
        "",
        _ansi("Severity Breakdown:", "brand", "bold", color=use_ansi),
    ]

    conf_sev: dict[str, int] = {sev: 0 for sev in _SEVERITY_ORDER}
    held_sev: dict[str, int] = {sev: 0 for sev in _SEVERITY_ORDER}
    for item in findings:
        sev = str(item.get("severity") or "info").lower()
        conf_sev[sev if sev in conf_sev else "info"] += 1
    for item in held:
        sev = str(item.get("severity") or "info").lower()
        held_sev[sev if sev in held_sev else "info"] += 1

    sev_rows = [
        [
            sev.upper(),
            str(conf_sev[sev]),
            str(held_sev[sev]),
            str(conf_sev[sev] + held_sev[sev]),
        ]
        for sev in _SEVERITY_ORDER
    ]
    lines.extend(_format_table(
        ("SEVERITY", "CONFIRMED", "HELD", "TOTAL"),
        sev_rows,
        right_align={1, 2, 3},
        color=use_ansi,
    ))

    lines.append("")
    lines.append(_ansi("Findings:", "brand", "bold", color=use_ansi))
    finding_rows: list[list[str]] = []
    for item in findings:
        sha = str(item.get("evidence_sha256") or "")
        digest_prefix = sha[:12] if sha else "-"
        lvl = int(item.get("proof_level") or 0)
        finding_rows.append([
            _badge("confirmed", color=use_ansi),
            str(item.get("severity") or "info").upper(),
            f"L{lvl}",
            digest_prefix,
            _truncate_text(str(item.get("title") or "(untitled)"), 56),
        ])
    for item in held:
        sha = str(item.get("evidence_sha256") or "")
        digest_prefix = sha[:12] if sha else "-"
        lvl = int(item.get("proof_level") or 0)
        verdict = str(item.get("reviewer_verdict") or "").lower()
        item_status = str(item.get("status") or "held").lower()
        tag = "rejected" if verdict == "reject" else (
            "decoy" if item_status == "suspected_decoy" else "held"
        )
        finding_rows.append([
            _badge(tag, color=use_ansi),
            str(item.get("severity") or "info").upper(),
            f"L{lvl}",
            digest_prefix,
            _truncate_text(str(item.get("title") or "(untitled)"), 56),
        ])

    if finding_rows:
        lines.extend(_format_table(
            ("STATUS", "SEV", "PROOF", "EVIDENCE", "TITLE"),
            finding_rows,
            color=use_ansi,
        ))
    else:
        lines.append("  None recorded.")

    limitations = [str(x) for x in (delivery.get("limitations") or []) if str(x).strip()]
    if limitations:
        lines.append("")
        lines.append(_ansi("Limitations:", "bold", color=use_ansi))
        for note in limitations[:5]:
            lines.append(f"  - {_truncate_text(note, 96)}")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Pretty views for `lasr status --pretty` and `lasr sessions list --pretty`
# ---------------------------------------------------------------------------

def format_status_pretty(
    data: dict[str, Any],
    *,
    color: bool | None = None,
) -> str:
    """Render live hunt status JSON as a clean aligned terminal table."""
    use_ansi = _resolve_color(color)
    run_id = terminal_safe(str(data.get("run_id") or "-"))
    stop_reason = str(data.get("stop_reason") or "").strip()
    raw_status = str(
        data.get("status")
        or stop_reason
        or ("running" if ("intents" in data or "updated_at" in data) else "unknown")
    )
    degraded = bool(data.get("degraded"))
    updated = _format_timestamp(data.get("updated_at"))
    elapsed_raw = data.get("elapsed_seconds")
    if elapsed_raw is None and isinstance(data.get("started_at"), (int, float)) \
            and isinstance(data.get("updated_at"), (int, float)):
        elapsed_raw = float(data["updated_at"]) - float(data["started_at"])
    elapsed = _format_elapsed(elapsed_raw)

    raw_findings = data.get("findings")
    confirmed_count = (
        len(raw_findings) if isinstance(raw_findings, list)
        else int(raw_findings or 0)
    )
    raw_held = data.get("held_findings")
    held_count = (
        len(raw_held) if isinstance(raw_held, list)
        else int(raw_held or 0)
    )
    cost_val = data.get("cost_usd")
    if cost_val is None and isinstance(data.get("usd"), dict):
        cost_val = data["usd"].get("cost_usd")
    spend = _format_usd(cost_val)

    llm_calls = int(data.get("llm_calls") or 0)
    tool_calls = int(data.get("tool_calls") or 0)
    in_tok = int(data.get("input_tokens") or 0)
    out_tok = int(data.get("output_tokens") or 0)

    badges = _badge(raw_status, color=use_ansi)
    if degraded:
        badges += " " + _badge("degraded", color=use_ansi)

    lines: list[str] = [
        f"{_ansi('LASR Hunt Status', 'brand', 'bold', color=use_ansi)}  "
        f"{_ansi(run_id, 'bold', color=use_ansi)}  {badges}",
        "",
    ]

    summary_rows = [
        ["Run ID", run_id],
        ["Status", badges],
        ["Updated", updated],
        ["Elapsed", elapsed],
        ["Findings", f"{confirmed_count} confirmed / {held_count} held"],
        ["Spend", spend],
        ["Calls", f"{llm_calls} llm / {tool_calls} tool"],
        ["Tokens", f"{in_tok} in / {out_tok} out"],
    ]
    lines.extend(_format_table(
        ("METRIC", "VALUE"),
        summary_rows,
        color=use_ansi,
    ))

    per_role = data.get("per_role")
    if isinstance(per_role, dict) and per_role:
        role_rows: list[list[str]] = []
        for role_name in sorted(per_role):
            stats = per_role.get(role_name) or {}
            if not isinstance(stats, dict):
                continue
            role_rows.append([
                str(role_name),
                _truncate_text(str(stats.get("model") or "-"), 36),
                str(int(stats.get("llm_calls") or 0)),
                str(int(stats.get("input_tokens") or 0)),
                str(int(stats.get("output_tokens") or 0)),
            ])
        if role_rows:
            lines.append("")
            lines.append(_ansi("Roles:", "brand", "bold", color=use_ansi))
            lines.extend(_format_table(
                ("ROLE", "MODEL", "CALLS", "IN_TOK", "OUT_TOK"),
                role_rows,
                right_align={2, 3, 4},
                color=use_ansi,
            ))

    intents = data.get("intents")
    if isinstance(intents, list) and intents:
        intent_rows: list[list[str]] = []
        for item in intents:
            if not isinstance(item, dict):
                continue
            title = _truncate_text(str(item.get("title") or "-"), 46)
            blocked = str(item.get("blocked_reason") or "").strip()
            detail = f"{title} ({_truncate_text(blocked, 28)})" if blocked else title
            intent_rows.append([
                terminal_safe(str(item.get("id") or "-")),
                _badge(str(item.get("status") or "pending"), color=use_ansi),
                str(int(item.get("attempts") or 0)),
                str(int(item.get("facts_written") or 0)),
                detail,
            ])
        if intent_rows:
            lines.append("")
            lines.append(_ansi("Intents:", "brand", "bold", color=use_ansi))
            lines.extend(_format_table(
                ("ID", "STATUS", "ATT", "FACTS", "TITLE"),
                intent_rows,
                right_align={2, 3},
                color=use_ansi,
            ))

    alerts = [str(a) for a in (data.get("alerts") or []) if str(a).strip()]
    if alerts:
        lines.append("")
        lines.append(_ansi("Alerts:", "warn", "bold", color=use_ansi))
        for alert in alerts:
            lines.append(f"  - {terminal_safe(alert)}")

    return "\n".join(lines)


def collect_pretty_sessions(store: Any) -> list[dict[str, Any]]:
    """Enrich ``list_runs(store)`` read-only with timestamps, findings, and spend."""
    from .sessions import _all_events, list_runs

    base_runs = list_runs(store)
    if not base_runs:
        return []

    events = _all_events(store)
    meta: dict[str, dict[str, Any]] = {}
    usage_cost_by_run: dict[str, float] = {}

    for event in events:
        payload = event.payload or {}
        if event.event_type == "usage.recorded":
            obj_id = str(payload.get("objective_id") or "")
            if obj_id:
                usage_cost_by_run[obj_id] = (
                    usage_cost_by_run.get(obj_id, 0.0)
                    + float(payload.get("cost_usd") or 0.0)
                )
        run_id = str(payload.get("run_id") or "")
        if not run_id:
            continue
        info = meta.setdefault(run_id, {
            "started_at": "",
            "first_at": "",
            "updated_at": "",
            "elapsed_seconds": None,
            "summary_cost_usd": None,
            "summary_confirmed": None,
            "summary_held": None,
            "confirmed_ids": set(),
            "held_ids": set(),
        })
        if not info["first_at"]:
            info["first_at"] = event.created_at
        info["updated_at"] = event.created_at
        if event.event_type == "hunt.started" and not info["started_at"]:
            info["started_at"] = event.created_at
        elif event.event_type == "hunt.summary":
            if payload.get("elapsed_seconds") is not None:
                try:
                    info["elapsed_seconds"] = float(payload["elapsed_seconds"])
                except (TypeError, ValueError):
                    pass
            if payload.get("cost_usd") is not None:
                try:
                    info["summary_cost_usd"] = float(payload["cost_usd"])
                except (TypeError, ValueError):
                    pass
            if isinstance(payload.get("findings"), list):
                info["summary_confirmed"] = len(payload["findings"])
            if isinstance(payload.get("held_findings"), list):
                info["summary_held"] = len(payload["held_findings"])
        elif event.event_type == "hunt.finding":
            fid = str(payload.get("id") or f"seq:{event.seq}")
            if str(payload.get("status") or "").lower() == "confirmed":
                info["confirmed_ids"].add(fid)
                info["held_ids"].discard(fid)
            else:
                info["held_ids"].add(fid)
                info["confirmed_ids"].discard(fid)
        elif event.event_type == "hunt.finding_upgraded":
            orig = str(payload.get("duplicate_of") or "")
            if orig:
                info["held_ids"].discard(orig)
                info["confirmed_ids"].add(orig)
        elif event.event_type == "finding.reviewed":
            fid = str(payload.get("finding_id") or "")
            verdict = str(payload.get("verdict") or "")
            if fid and verdict in {"downgrade_held", "reject"}:
                info["confirmed_ids"].discard(fid)
                info["held_ids"].add(fid)

    enriched: list[dict[str, Any]] = []
    for run in base_runs:
        rid = str(run.get("run_id") or "")
        info = meta.get(rid, {})
        started_at = info.get("started_at") or info.get("first_at") or ""
        updated_at = info.get("updated_at") or ""
        elapsed = info.get("elapsed_seconds")
        if elapsed is None and started_at and updated_at:
            start_dt = _parse_iso_datetime(started_at)
            end_dt = _parse_iso_datetime(updated_at)
            if start_dt is not None and end_dt is not None:
                elapsed = max(0.0, (end_dt - start_dt).total_seconds())

        conf_ids = info.get("confirmed_ids") or set()
        held_ids = info.get("held_ids") or set()
        if conf_ids or held_ids:
            confirmed = len(conf_ids)
            held = len(held_ids)
        else:
            confirmed = int(info.get("summary_confirmed") or 0)
            held = int(info.get("summary_held") or 0)

        cost_usd = usage_cost_by_run.get(rid)
        if cost_usd is None:
            cost_usd = float(info.get("summary_cost_usd") or 0.0)

        enriched.append({
            **run,
            "started_at": started_at,
            "updated_at": updated_at,
            "elapsed_seconds": elapsed,
            "confirmed_findings": confirmed,
            "held_findings": held,
            "cost_usd": cost_usd,
        })
    return enriched


def format_sessions_pretty(
    rows: Sequence[dict[str, Any]],
    *,
    color: bool | None = None,
) -> str:
    """Render enriched session summaries as a clean aligned table."""
    if not rows:
        return "No hunt sessions found."
    use_ansi = _resolve_color(color)
    table_rows: list[list[str]] = []
    for row in rows:
        rid = terminal_safe(str(row.get("run_id") or "-"))
        status = str(row.get("status") or "unknown")
        mode = str(row.get("mode") or "-")
        updated = _format_timestamp(row.get("updated_at") or row.get("started_at"))
        elapsed = _format_elapsed(row.get("elapsed_seconds"))
        conf = int(row.get("confirmed_findings") or 0)
        held = int(row.get("held_findings") or 0)
        findings_text = f"{conf} / {held}"
        spend = _format_usd(row.get("cost_usd"))
        target = str(row.get("target") or "").strip()
        goal = str(row.get("goal") or "").strip()
        desc_parts = [part for part in (target, goal) if part]
        desc = _truncate_text(" | ".join(desc_parts) if desc_parts else "-", 44)
        table_rows.append([
            rid,
            _badge(status, color=use_ansi),
            mode,
            updated,
            elapsed,
            findings_text,
            spend,
            desc,
        ])

    lines = [
        f"{_ansi('LASR Sessions', 'brand', 'bold', color=use_ansi)} "
        f"({len(rows)} run(s))",
        "",
        *_format_table(
            ("RUN ID", "STATUS", "MODE", "UPDATED", "ELAPSED", "CONF/HELD", "SPEND", "TARGET | GOAL"),
            table_rows,
            right_align={4, 5, 6},
            color=use_ansi,
        ),
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Offline `lasr hunt --explain` validation & plan rendering
# ---------------------------------------------------------------------------

def _roe_host_matches(host: str, pattern: str) -> bool:
    clean_host = host.lower().rstrip(".")
    clean_pat = pattern.lower().rstrip(".")
    if clean_pat.startswith("*."):
        suffix = clean_pat[1:]
        return clean_host.endswith(suffix) and len(clean_host) > len(suffix)
    return clean_host == clean_pat


def build_hunt_explain_plan(
    args: argparse.Namespace,
    config: Any,
    *,
    extra_headers: dict[str, str] | None = None,
    secret_header_names: tuple[str, ...] = (),
    goal_set: bool = True,
) -> dict[str, Any]:
    """Validate target, scope, policy, RoE, providers, and gates offline."""
    from .bundles import resolve_policy_and_roe
    from .gate import scope_is_production
    from .identities import IdentityJar
    from .opplan import OPPlan
    from .pacing import resolve_guidelines
    from .providers import (
        resolve_fallback_provider,
        resolve_hunt_providers,
        resolve_provider_for_role,
        resolve_reviewer_enabled,
        resolve_reviewer_provider,
        resolve_specialist_specs,
        resolve_worker_specs,
    )
    from .reliability import PriceTable
    from .runtime_security import NeverList, SandboxLimits
    from .tools_base import HuntScope, _normalise_host, parse_identify_header
    from .ttda import TTDAPolicy

    warnings: list[str] = []
    if not goal_set:
        warnings.append("--goal is not set (required before running a live hunt).")

    scope = HuntScope.build(config.target, config.scope)
    identify = parse_identify_header(config.identify)
    production = scope_is_production(scope.allowed_hosts)
    if config.approval_mode == "allow" and production:
        raise ValueError(
            "production target rejects approval mode 'allow'; use ask, risk, or block"
        )
    effective_approval = (
        ("ask" if production else "allow")
        if config.approval_mode == "auto" else config.approval_mode
    )

    try:
        policy, roe = resolve_policy_and_roe(
            policy_bundle_path=config.policy_bundle_path,
            policy_path=config.policy_path,
            roe_path=config.roe_path,
        )
    except (OSError, ValueError) as exc:
        raise ValueError(f"policy/RoE validation failed: {exc}") from exc

    roe_window_status = "inactive"
    if roe is not None:
        now = datetime.now(timezone.utc)
        if now < roe.valid_from:
            roe_window_status = "not_yet_valid"
            warnings.append(
                f"RoE engagement is not valid until {roe.valid_from.isoformat()}."
            )
        elif now > roe.valid_until:
            roe_window_status = "expired"
            warnings.append(
                f"RoE engagement expired at {roe.valid_until.isoformat()}."
            )
        else:
            roe_window_status = "active"
        if config.target:
            target_host = _normalise_host(config.target)
            if not any(_roe_host_matches(target_host, pat) for pat in roe.allowed_hosts):
                raise ValueError(
                    f"target host {target_host!r} is not allowed by RoE allowed_hosts "
                    f"({', '.join(roe.allowed_hosts)})"
                )
        uncovered_scope = [
            host for host in scope.allowed_hosts
            if not host.startswith("*.")
            and not any(_roe_host_matches(host, pat) for pat in roe.allowed_hosts)
        ]
        if uncovered_scope:
            warnings.append(
                "scope host(s) not covered by RoE allowed_hosts: "
                + ", ".join(uncovered_scope)
            )

    if config.opplan_path:
        try:
            raw_opplan = json.loads(Path(config.opplan_path).read_text(encoding="utf-8"))
            OPPlan.from_dict(raw_opplan)
        except (OSError, ValueError) as exc:
            raise ValueError(f"cannot load OPPLAN {config.opplan_path}: {exc}") from exc

    try:
        never_list = (
            NeverList.load(config.never_list_path)
            if config.never_list_path else NeverList.default()
        )
    except ValueError as exc:
        raise ValueError(f"invalid never-list: {exc}") from exc

    try:
        sandbox_limits = (
            SandboxLimits.load(config.sandbox_limits_path)
            if config.sandbox_limits_path else SandboxLimits()
        )
    except (OSError, ValueError) as exc:
        raise ValueError(f"invalid sandbox-limits: {exc}") from exc

    if config.ttda_enabled and config.ttda_policy_path:
        try:
            TTDAPolicy.load(config.ttda_policy_path)
        except (OSError, ValueError) as exc:
            raise ValueError(f"invalid ttda-policy: {exc}") from exc

    identity_names: list[str] = []
    if config.identities_path:
        try:
            jar = IdentityJar.load(config.identities_path)
            try:
                identity_names = jar.names()
            finally:
                jar.close()
        except (OSError, ValueError) as exc:
            raise ValueError(f"invalid identities file: {exc}") from exc

    if config.prices_file:
        try:
            PriceTable.load(config.prices_file)
        except (OSError, ValueError) as exc:
            raise ValueError(f"invalid prices file: {exc}") from exc

    if config.source_index_path and not Path(config.source_index_path).exists():
        raise ValueError(f"source index not found: {config.source_index_path}")

    reviewer_enabled = resolve_reviewer_enabled(args)
    fallback_spec = resolve_fallback_provider(args)
    planner_info: dict[str, Any] | None = None
    worker_infos: list[dict[str, Any]] = []
    specialist_infos: dict[str, dict[str, Any]] = {}
    reviewer_info: dict[str, Any] | None = None
    context_models: list[str] = []

    if config.mode == "single":
        worker_spec = resolve_provider_for_role("worker", args)
        if not worker_spec.model:
            raise ValueError(
                "no model configured for the worker. Pass --worker-model or --model, "
                "set LASR_LLM_MODEL, or run `lasr init`."
            )
        worker_infos.append(worker_spec.public_dict())
        context_models.append(worker_spec.model)
        if reviewer_enabled:
            reviewer_spec = resolve_reviewer_provider(args, worker_spec)
            if not reviewer_spec.model:
                raise ValueError(
                    "no model configured for the reviewer. Pass "
                    "--reviewer-model or --model, or set LASR_REVIEWER_MODEL."
                )
            reviewer_info = reviewer_spec.public_dict()
            context_models.append(reviewer_spec.model)
    else:
        planner_spec, worker_spec = resolve_hunt_providers(args)
        worker_specs = resolve_worker_specs(args, worker_spec)
        specialist_specs = resolve_specialist_specs(args)
        planner_info = planner_spec.public_dict()
        worker_infos = [spec.public_dict() for spec in worker_specs]
        specialist_infos = {
            name: spec.public_dict()
            for name, spec in sorted(specialist_specs.items())
        }
        context_models.append(planner_spec.model)
        context_models.extend(spec.model for spec in worker_specs if spec.model)
        if reviewer_enabled:
            reviewer_spec = resolve_reviewer_provider(args, worker_spec)
            if not reviewer_spec.model:
                raise ValueError(
                    "no model configured for the reviewer. Pass "
                    "--reviewer-model or --model, or set LASR_REVIEWER_MODEL."
                )
            reviewer_info = reviewer_spec.public_dict()
            context_models.append(reviewer_spec.model)

    if fallback_spec is not None and fallback_spec.model:
        context_models.append(fallback_spec.model)
    config.apply_model_context_cap(context_models)

    guidelines = resolve_guidelines(config, policy)
    kill_switch_tripped = bool(
        config.kill_switch_path and Path(config.kill_switch_path).exists()
    )
    if kill_switch_tripped:
        warnings.append(f"kill-switch file currently exists: {config.kill_switch_path}")

    policy_info: dict[str, Any] = {"active": policy is not None}
    if policy is not None:
        policy_info.update({
            "allow_methods": sorted(policy.allow_methods),
            "deny_methods": sorted(policy.deny_methods),
            "allow_paths": list(policy.allow_paths),
            "deny_paths": list(policy.deny_paths),
            "tool_allow": sorted(policy.tool_allow),
            "tool_deny": sorted(policy.tool_deny),
            "max_requests_total": policy.max_requests_total,
            "max_requests_per_host": policy.max_requests_per_host,
            "max_requests_per_path": policy.max_requests_per_path,
            "require_identity": policy.require_identity,
        })

    roe_info: dict[str, Any] = {"active": roe is not None}
    if roe is not None:
        roe_info.update({
            "engagement_id": roe.engagement_id,
            "authorized_by": roe.authorized_by,
            "valid_from": roe.valid_from.isoformat(),
            "valid_until": roe.valid_until.isoformat(),
            "window_status": roe_window_status,
            "allowed_hosts": list(roe.allowed_hosts),
            "allowed_methods": sorted(roe.allowed_methods),
            "allowed_path_prefixes": list(roe.allowed_path_prefixes),
            "allowed_tools": sorted(roe.allowed_tools),
            "denied_tools": sorted(roe.denied_tools),
            "approval_required_tools": sorted(roe.approval_required_tools),
        })

    safety_gates: list[dict[str, Any]] = [
        {
            "gate": "scope_allowlist",
            "active": True,
            "detail": f"{len(scope.allowed_hosts)} host(s): {', '.join(scope.allowed_hosts)}",
        },
        {
            "gate": "approval_gate",
            "active": True,
            "detail": (
                f"configured={config.approval_mode}, effective={effective_approval}, "
                f"timeout={config.approval_timeout:g}s, "
                f"judge={'on' if config.approval_judge else 'off'}"
            ),
        },
        {
            "gate": "policy_gate",
            "active": policy is not None,
            "detail": (
                f"bundle={bool(config.policy_bundle_path)}, "
                f"caps={policy.max_requests_total}/{policy.max_requests_per_host}/{policy.max_requests_per_path}"
                if policy is not None else "no operator policy file"
            ),
        },
        {
            "gate": "roe_contract",
            "active": roe is not None,
            "detail": (
                f"id={roe.engagement_id}, window={roe_window_status}"
                if roe is not None else "no RoE contract"
            ),
        },
        {
            "gate": "ttda_guard",
            "active": bool(config.ttda_enabled),
            "detail": (
                f"enabled (target={config.ttda_target_id or config.target or 'auto'})"
                if config.ttda_enabled else "disabled (--no-ttda)"
            ),
        },
        {
            "gate": "never_list",
            "active": True,
            "detail": (
                f"{len(never_list.paths)} paths, {len(never_list.commands)} cmds, "
                f"{len(never_list.hosts)} hosts"
            ),
        },
        {
            "gate": "sandbox",
            "active": True,
            "detail": (
                f"backend={config.sandbox_backend}, "
                f"cpu={sandbox_limits.cpu_seconds}s, "
                f"max_output={sandbox_limits.max_output_bytes} bytes"
            ),
        },
        {
            "gate": "kill_switch",
            "active": bool(config.kill_switch_path),
            "detail": (
                f"{config.kill_switch_path} ({'TRIPPED' if kill_switch_tripped else 'armed'})"
                if config.kill_switch_path else "not configured"
            ),
        },
        {
            "gate": "host_pacer",
            "active": True,
            "detail": (
                f"max_rps={guidelines.max_rps:g}, burst={guidelines.burst}, "
                f"concurrency={guidelines.max_concurrency}, "
                f"block_threshold={guidelines.block_threshold}"
            ),
        },
        {
            "gate": "host_attention",
            "active": bool(config.host_attention),
            "detail": (
                f"max_share={config.attention_max_share:.2f}, "
                f"min_checks={config.attention_min_checks_per_host}"
                if config.host_attention else "disabled"
            ),
        },
        {
            "gate": "frontier_gate",
            "active": bool(config.frontier_gate_conclude),
            "detail": (
                f"conclude_veto=on, limit={config.frontier_limit}"
                if config.frontier_gate_conclude else "conclude_veto=off"
            ),
        },
        {
            "gate": "disposable_writes",
            "active": bool(config.disposable_writes),
            "detail": "enabled" if config.disposable_writes else "off",
        },
        {
            "gate": "evidence_and_redaction",
            "active": True,
            "detail": "deterministic proof gate + OutputChokePoint secret redaction",
        },
    ]

    header_names = sorted({identify[0], *(extra_headers or {}).keys()})
    return {
        "explain": True,
        "valid": True,
        "target": config.target,
        "target_classification": "production" if production else "loopback",
        "goal": args.goal or "" if goal_set else "",
        "goal_set": goal_set,
        "scope": list(scope.allowed_hosts),
        "mode": config.mode,
        "workers": config.workers if config.mode == "team" else 1,
        "max_rounds": config.max_rounds if config.mode == "team" else None,
        "resume_run_id": config.resume_run_id or "",
        "identify_header": identify[0],
        "header_names": header_names,
        "secret_header_names": sorted(secret_header_names),
        "identities": identity_names,
        "approval": {
            "configured_mode": config.approval_mode,
            "effective_mode": effective_approval,
            "timeout_seconds": config.approval_timeout,
            "judge_enabled": bool(config.approval_judge),
        },
        "pacing": guidelines.to_dict(),
        "budgets": {
            "max_steps": config.max_steps,
            "max_llm_calls": config.max_llm_calls,
            "max_tool_calls": config.max_tool_calls,
            "max_tool_calls_per_intent": config.max_tool_calls_per_intent,
            "timeout_seconds": config.timeout_seconds,
            "max_cost_usd": config.max_cost_usd,
            "max_tokens": config.max_tokens,
            "context_char_cap": config.effective_context_char_cap,
            "context_cap_source": config.context_cap_source,
        },
        "providers": {
            "planner": planner_info,
            "workers": worker_infos,
            "reviewer": reviewer_info,
            "reviewer_enabled": reviewer_enabled,
            "fallback": fallback_spec.public_dict() if fallback_spec else None,
            "specialists": specialist_infos,
        },
        "policy": policy_info,
        "roe": roe_info,
        "safety_gates": safety_gates,
        "warnings": warnings,
    }


def format_hunt_explain(
    plan: dict[str, Any],
    *,
    color: bool | None = None,
) -> str:
    """Format an offline `lasr hunt --explain` execution plan for operators."""
    use_ansi = _resolve_color(color)
    target = terminal_safe(str(plan.get("target") or "(scope-only)"))
    classification = str(plan.get("target_classification") or "unknown")
    scope = ", ".join(plan.get("scope") or ()) or "(none)"
    mode = str(plan.get("mode") or "team")
    workers = int(plan.get("workers") or 1)
    max_rounds = plan.get("max_rounds")
    mode_detail = (
        f"team (workers={workers}, max_rounds={max_rounds})"
        if mode == "team" else "single"
    )
    goal_text = (
        _truncate_text(str(plan.get("goal") or ""), 76)
        if plan.get("goal_set") else "(not set — pass --goal to execute)"
    )

    approval = plan.get("approval") or {}
    pacing = plan.get("pacing") or {}
    budgets = plan.get("budgets") or {}
    providers = plan.get("providers") or {}

    lines: list[str] = [
        f"{_ansi('LASR Hunt Plan (Offline Dry-Run)', 'brand', 'bold', color=use_ansi)}  "
        f"{_badge('valid', color=use_ansi)}",
        "",
        f"  {'Target:':<16} {target} ({classification})",
        f"  {'Scope Allowlist:':<16} {scope}",
        f"  {'Mode / Workers:':<16} {mode_detail}",
        f"  {'Goal:':<16} {goal_text}",
        (
            f"  {'Approval Mode:':<16} {approval.get('configured_mode')} -> "
            f"effective={approval.get('effective_mode')} "
            f"(timeout={approval.get('timeout_seconds')}s, "
            f"judge={'on' if approval.get('judge_enabled') else 'off'})"
        ),
        (
            f"  {'Pacing Caps:':<16} max_rps={pacing.get('max_rps')}, "
            f"burst={pacing.get('burst')}, "
            f"concurrency={pacing.get('max_concurrency')}, "
            f"retries={pacing.get('max_retries')}, "
            f"block_threshold={pacing.get('block_threshold')}, "
            f"pause={pacing.get('pause_seconds')}s"
        ),
        (
            f"  {'Budgets:':<16} steps={budgets.get('max_steps')}, "
            f"llm_calls={budgets.get('max_llm_calls')}, "
            f"tool_calls={budgets.get('max_tool_calls')}, "
            f"timeout={budgets.get('timeout_seconds')}s, "
            f"max_cost_usd={budgets.get('max_cost_usd') if budgets.get('max_cost_usd') is not None else 'unset'}, "
            f"ctx_cap={budgets.get('context_char_cap')} ({budgets.get('context_cap_source')})"
        ),
        "",
        _ansi("Providers:", "brand", "bold", color=use_ansi),
    ]

    def _fmt_provider(label: str, info: dict[str, Any] | None) -> str:
        if not info:
            return f"  {label:<12} disabled"
        prof = info.get("profile") or "-"
        model = info.get("model") or "-"
        src = info.get("source") or "-"
        url = info.get("base_url") or "-"
        return f"  {label:<12} model={model} profile={prof} source={src} url={url}"

    if mode == "team":
        lines.append(_fmt_provider("planner:", providers.get("planner")))
    for idx, winfo in enumerate(providers.get("workers") or ()):
        tag = f"worker[{idx}]:" if len(providers.get("workers") or ()) > 1 else "worker:"
        lines.append(_fmt_provider(tag, winfo))
    lines.append(
        _fmt_provider(
            "reviewer:",
            providers.get("reviewer") if providers.get("reviewer_enabled") else None,
        )
    )
    if providers.get("fallback"):
        lines.append(_fmt_provider("fallback:", providers.get("fallback")))

    lines.append("")
    lines.append(_ansi("Active Safety Gates:", "brand", "bold", color=use_ansi))
    gate_rows = [
        [
            str(item.get("gate") or ""),
            _badge("active" if item.get("active") else "off", color=use_ansi),
            _truncate_text(str(item.get("detail") or ""), 64),
        ]
        for item in (plan.get("safety_gates") or ())
    ]
    lines.extend(_format_table(
        ("GATE", "STATE", "CONFIGURATION"),
        gate_rows,
        color=use_ansi,
    ))

    warnings = [str(w) for w in (plan.get("warnings") or ()) if str(w).strip()]
    if warnings:
        lines.append("")
        lines.append(_ansi("Warnings:", "warn", "bold", color=use_ansi))
        for warning in warnings:
            lines.append(f"  - {terminal_safe(warning)}")

    return "\n".join(lines)


class InteractiveTerminalApprover:
    """Thread-safe inline terminal approval prompt on stderr/stdin.

    Redacts tool arguments before displaying, never pollutes stdout JSON,
    and fails closed (returns False) on non-TTY, EOF, or invalid input.
    """

    def __init__(self, *, input_stream: Any = None,
                 output_stream: Any = None) -> None:
        import threading
        self._lock = threading.Lock()
        self._in = input_stream
        self._out = output_stream

    def __call__(self, payload: dict[str, Any]) -> bool:
        from .secret_hygiene import redact_value

        in_stream = sys.stdin if self._in is None else self._in
        out_stream = sys.stderr if self._out is None else self._out
        if self._in is None and not getattr(in_stream, "isatty", lambda: False)():
            return False
        tool = terminal_safe(str(payload.get("tool") or "unknown"))
        risk = terminal_safe(str(payload.get("risk_level") or "unknown"))
        role = terminal_safe(str(payload.get("role") or "-"))
        intent_id = terminal_safe(str(payload.get("intent_id") or "-"))
        safe_args = redact_value(payload.get("arguments") or {})
        args_json = terminal_safe(
            json.dumps(safe_args, sort_keys=True, ensure_ascii=False)[:400]
        )
        with self._lock:
            try:
                out_stream.write(
                    f"\n[LASR approval] tool={tool} risk={risk} "
                    f"role={role} intent={intent_id}\n"
                    f"  args: {args_json}\n"
                    "  Approve? [y]es / [n]o (default: no): "
                )
                out_stream.flush()
                line = in_stream.readline()
            except Exception:
                return False
            if not line:
                return False
            answer = str(line).strip().lower()
            return answer in ("y", "yes", "a", "approve")
