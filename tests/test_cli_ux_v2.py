"""Comprehensive tests for CLI UX v2: completions, report, --pretty views, and hunt --explain."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from lasr import cli, cli_ux
from lasr.budget import BudgetLedger
from lasr.bundles import sign_bundle, write_bundle
from lasr.providers import ProviderProfile, ProviderStore
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor

TARGET = "http://127.0.0.1:9"
BASELINE = hashlib.sha256(b"baseline").hexdigest()


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch, tmp_path):
    monkeypatch.setenv("LASR_CONFIG_DIR", str(tmp_path / "config"))
    for key in list(os.environ):
        if key.startswith("LASR_") and key != "LASR_CONFIG_DIR":
            monkeypatch.delenv(key, raising=False)


def _run_cli(monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["lasr", *[str(item) for item in argv]])
    code = 0
    try:
        cli.main()
    except SystemExit as exc:
        code = exc.code
    out, err = capsys.readouterr()
    if code is None:
        code = 0
    elif isinstance(code, str):
        err += code
        code = 1
    return code, out, err


def _seed_report_db(tmp_path: Path, run_id: str = "run-ux-1") -> tuple[Path, str]:
    db = tmp_path / "report.db"
    store = EventStore(db)
    tools = ToolExecutor(
        store=store,
        run_id=run_id,
        workspace=tmp_path / "ws",
        scope=HuntScope.build(TARGET),
    )
    store.append(
        "hunt.started",
        {
            "run_id": run_id,
            "mode": "team",
            "goal": "Verify auth and access controls",
            "target": TARGET,
            "scope": ["127.0.0.1"],
        },
    )
    evidence_bytes = b"HTTP/1.1 200 OK\nsecret_hit=1 Authorization: Bearer sk-secret-token-1234567890abcdef\n"
    digest = store.put_evidence(
        evidence_bytes,
        "text/plain",
        run_id=run_id,
        tool="http_request",
        tool_call_id="c1",
    )
    store.put_evidence(
        b"baseline",
        "text/plain",
        run_id=run_id,
        tool="http_request",
        tool_call_id="c-base",
    )
    conf = tools.execute(
        "record_finding",
        {
            "title": "Admin bypass on /api/users",
            "severity": "high",
            "verified": True,
            "evidence": "secret_hit=1",
            "verification_method": "replayed unauthenticated GET /api/users",
            "evidence_sha256": digest,
            "evidence_quote": "secret_hit=1",
            "caller_privilege": "user",
            "upstream_verified": True,
            "stubbed_components": [],
            "negative_control_sha256": BASELINE,
            "cwe": ["CWE-284"],
        },
        {"role": "worker", "intent_id": "i1"},
    )
    assert conf["status"] == "confirmed"
    store.append(
        "finding.reviewed",
        {
            "run_id": run_id,
            "finding_id": conf["id"],
            "verdict": "uphold",
            "reasons": ["verified replay"],
            "reviewer_model": "reviewer-m",
        },
    )

    # Second finding: held (unverified)
    store.append(
        "hunt.finding",
        {
            "run_id": run_id,
            "id": "f-held",
            "title": "Potential verbose stack trace",
            "severity": "medium",
            "status": "held",
            "held_reason": "missing negative control",
            "evidence_sha256": digest,
        },
    )

    # Third finding: confirmed initially then rejected by reviewer
    store.append(
        "hunt.finding",
        {
            "run_id": run_id,
            "id": "f-rej",
            "title": "False positive reflection",
            "severity": "low",
            "status": "confirmed",
            "evidence_sha256": digest,
            "evidence_quote": "secret_hit=1",
        },
    )
    store.append(
        "finding.reviewed",
        {
            "run_id": run_id,
            "finding_id": "f-rej",
            "verdict": "reject",
            "reasons": ["harmless reflection"],
            "reviewer_model": "reviewer-m",
        },
    )

    BudgetLedger(store).record(
        run_id,
        "openai",
        "gpt-4o",
        input_tokens=120,
        output_tokens=60,
        cost_usd=0.0125,
    )
    store.append(
        "hunt.summary",
        {
            "run_id": run_id,
            "status": "finished",
            "elapsed_seconds": 42.7,
            "final_message": "Assessment complete Authorization: Bearer sk-secret-token-1234567890abcdef",
        },
    )
    store.close()
    return db, digest


# ---------------------------------------------------------------------------
# 1. COMMAND_GROUPS coverage & grouped help
# ---------------------------------------------------------------------------


def test_command_groups_full_coverage_and_placements(monkeypatch, capsys):
    parser = cli.build_parser()
    registered = set(cli_ux._subcommand_names(parser))
    grouped = {cmd for _group, cmds in cli_ux.COMMAND_GROUPS for cmd in cmds}

    assert grouped == registered
    groups_map = dict(cli_ux.COMMAND_GROUPS)
    assert "completion" in groups_map["Start & Setup"]
    assert "report" in groups_map["Inspect & Deliver"]

    help_text = cli_ux.format_grouped_root_help(parser, color=False)
    assert "Other:" not in help_text
    assert re.search(r"(?ms)^Start & Setup:.*?\bcompletion\b", help_text)
    assert re.search(r"(?ms)^Inspect & Deliver:.*?\breport\b", help_text)


# ---------------------------------------------------------------------------
# 2. Shell completion (`lasr completion {bash,zsh,fish}`)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("shell", ["bash", "zsh", "fish"])
def test_completion_cli_generates_dynamic_commands_and_flags(
    shell, monkeypatch, capsys
):
    code, out, err = _run_cli(monkeypatch, capsys, "completion", shell)
    assert code == 0, err
    for cmd in (
        "hunt", "packs", "delivery", "report", "dashboard", "sessions",
        "completion", "status", "provider", "doctor", "xss-scan",
    ):
        assert cmd in out
    for flag_token in ("explain", "dry-run", "explain-json", "pretty", "format", "sarif"):
        assert flag_token in out


def test_completion_bash_syntax_and_live_completions(monkeypatch, capsys):
    code, script, err = _run_cli(monkeypatch, capsys, "completion", "bash")
    assert code == 0, err
    assert "complete -o bashdefault -o default -F _lasr_completions lasr" in script

    if shutil.which("bash") is None:
        pytest.skip("bash not available")

    syntax = subprocess.run(
        ["bash", "-n"],
        input=script,
        capture_output=True,
        text=True,
    )
    assert syntax.returncode == 0, syntax.stderr

    # Verify eval + actual completion lookup for root, nested, and choice flags.
    probe = "\n".join([
        'eval "$LASR_BASH_COMP"',
        'COMP_WORDS=(lasr ""); COMP_CWORD=1; _lasr_completions',
        'echo "ROOT:${COMPREPLY[*]}"',
        'COMP_WORDS=(lasr hunt --ex); COMP_CWORD=2; _lasr_completions',
        'echo "HUNT_EX:${COMPREPLY[*]}"',
        'COMP_WORDS=(lasr hunt --mode ""); COMP_CWORD=3; _lasr_completions',
        'echo "HUNT_MODE:${COMPREPLY[*]}"',
        'COMP_WORDS=(lasr report --format ""); COMP_CWORD=3; _lasr_completions',
        'echo "REPORT_FMT:${COMPREPLY[*]}"',
        'COMP_WORDS=(lasr sessions list --pr); COMP_CWORD=3; _lasr_completions',
        'echo "SESSIONS_LIST:${COMPREPLY[*]}"',
        'COMP_WORDS=(lasr packs search --stage ""); COMP_CWORD=4; _lasr_completions',
        'echo "PACKS_STAGE:${COMPREPLY[*]}"',
        'COMP_WORDS=(lasr completion ""); COMP_CWORD=2; _lasr_completions',
        'echo "COMPLETION:${COMPREPLY[*]}"',
    ])
    res = subprocess.run(
        ["bash", "-c", probe],
        env={**os.environ, "LASR_BASH_COMP": script},
        capture_output=True,
        text=True,
        check=True,
    )
    lines = dict(line.split(":", 1) for line in res.stdout.strip().splitlines())
    assert "report" in lines["ROOT"] and "completion" in lines["ROOT"]
    assert set(lines["HUNT_EX"].split()) == {"--explain", "--explain-json"}
    assert set(lines["HUNT_MODE"].split()) == {"team", "single"}
    assert set(lines["REPORT_FMT"].split()) == {"summary", "markdown", "json", "sarif"}
    assert lines["SESSIONS_LIST"].strip() == "--pretty"
    assert set(lines["PACKS_STAGE"].split()) == {"starter", "guided", "advanced"}
    assert set(lines["COMPLETION"].split()) == {"bash", "zsh", "fish"}


def test_completion_zsh_and_fish_structure_and_dynamic_reflection(monkeypatch, capsys):
    _, zsh_out, _ = _run_cli(monkeypatch, capsys, "completion", "zsh")
    assert zsh_out.startswith("#compdef lasr\n")
    assert "_lasr()" in zsh_out
    assert "_lasr_cmd_hunt()" in zsh_out
    assert "_lasr_cmd_report()" in zsh_out
    assert "_lasr_cmd_sessions_list()" in zsh_out
    assert "_lasr_cmd_completion()" in zsh_out
    assert "(summary markdown json sarif)" in zsh_out
    assert "(bash zsh fish)" in zsh_out

    _, fish_out, _ = _run_cli(monkeypatch, capsys, "completion", "fish")
    assert "complete -c lasr -e" in fish_out
    assert "function __lasr_cmd_path" in fish_out
    assert "__lasr_is_path 'sessions/list'" in fish_out
    assert "-l pretty" in fish_out
    assert "-l format -x -a 'summary markdown json sarif'" in fish_out
    assert "__lasr_is_path 'completion'" in fish_out

    # Dynamic reflection test on a synthetic parser.
    import argparse
    synth = argparse.ArgumentParser(prog="lasr")
    sub = synth.add_subparsers(dest="cmd")
    custom = sub.add_parser("custom-probe", help="custom probe command")
    custom.add_argument("--custom-mode", choices=["fast", "deep"], help="mode")
    for shell in ("bash", "zsh", "fish"):
        rendered = cli_ux.generate_completion(synth, shell)
        assert "custom-probe" in rendered
        assert "custom-mode" in rendered
        assert "fast" in rendered and "deep" in rendered

    with pytest.raises(ValueError, match="unsupported shell"):
        cli_ux.generate_completion(synth, "powershell")

    code, _, err = _run_cli(monkeypatch, capsys, "completion", "tcsh")
    assert code == 2 and "invalid choice" in err


# ---------------------------------------------------------------------------
# 3. `lasr report` subcommand
# ---------------------------------------------------------------------------


def test_report_summary_markdown_json_sarif_and_out_permissions(
    tmp_path, monkeypatch, capsys
):
    db, digest = _seed_report_db(tmp_path)

    # Default format is summary.
    code, out, err = _run_cli(monkeypatch, capsys, "report", "--db", db)
    assert code == 0, err
    assert "run-ux-1" in out
    assert "Confirmed: 1" in out
    assert "Held: 2" in out
    assert "Rejected: 1" in out
    assert "HIGH" in out and "MEDIUM" in out and "LOW" in out
    assert digest[:12] in out
    assert "Admin bypass on /api/users" in out
    assert "Potential verbose stack trace" in out
    assert "False positive reflection" in out
    assert "sk-secret-token-1234567890abcdef" not in out
    assert "\033[" not in out  # non-TTY stdout stays clean

    # Color-aware summary keeps alignment and emits ANSI when color=True.
    from lasr.delivery import CompletenessGate, build_delivery
    from lasr.redaction import finalize_report_draft
    store = EventStore(db)
    try:
        delivery = build_delivery(store, "run-ux-1")
        comp = CompletenessGate(store).check(delivery)
        redacted = finalize_report_draft(delivery).content
    finally:
        store.close()
    colored = cli_ux.format_report_summary(redacted, comp, color=True)
    assert "\033[" in colored
    assert "Admin bypass on /api/users" in colored

    # Summary --out strips ANSI and writes mode 0600.
    summary_out = tmp_path / "exports" / "summary.txt"
    code, _, _ = _run_cli(
        monkeypatch, capsys, "report", "--db", db, "--out", summary_out
    )
    assert code == 0
    assert stat.S_IMODE(summary_out.stat().st_mode) == 0o600
    summary_saved = summary_out.read_text(encoding="utf-8")
    assert "\033[" not in summary_saved
    assert "Confirmed: 1" in summary_saved

    # Markdown format + --out.
    md_out = tmp_path / "exports" / "report.md"
    code, out, _ = _run_cli(
        monkeypatch,
        capsys,
        "report",
        "--db",
        db,
        "--run-id",
        "run-ux-1",
        "--format",
        "markdown",
        "--out",
        md_out,
    )
    assert code == 0
    assert "# LASR Delivery: run-ux-1" in out
    assert "## Confirmed findings" in out
    assert "sk-secret-token-1234567890abcdef" not in out
    assert stat.S_IMODE(md_out.stat().st_mode) == 0o600
    assert "# LASR Delivery: run-ux-1" in md_out.read_text(encoding="utf-8")

    # JSON format + --out.
    json_out = tmp_path / "exports" / "report.json"
    code, out, _ = _run_cli(
        monkeypatch,
        capsys,
        "report",
        "--db",
        db,
        "--format",
        "json",
        "--out",
        json_out,
    )
    assert code == 0
    parsed = json.loads(out)
    assert parsed["run_id"] == "run-ux-1"
    assert parsed["proof_summary"]["confirmed"] == 1
    assert parsed["proof_summary"]["held"] == 2
    assert "sk-secret-token-1234567890abcdef" not in out
    assert stat.S_IMODE(json_out.stat().st_mode) == 0o600
    assert json.loads(json_out.read_text(encoding="utf-8"))["run_id"] == "run-ux-1"

    # SARIF format + --out.
    sarif_out = tmp_path / "exports" / "report.sarif"
    code, out, _ = _run_cli(
        monkeypatch,
        capsys,
        "report",
        "--db",
        db,
        "--format",
        "sarif",
        "--out",
        sarif_out,
    )
    assert code == 0
    sarif_doc = json.loads(out)
    assert sarif_doc["version"] == "2.1.0"
    assert sarif_doc["runs"][0]["tool"]["driver"]["name"] == "LASR"
    assert len(sarif_doc["runs"][0]["results"]) == 1
    assert stat.S_IMODE(sarif_out.stat().st_mode) == 0o600
    assert json.loads(sarif_out.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_report_handles_empty_db(tmp_path, monkeypatch, capsys):
    empty_db = tmp_path / "empty.db"
    EventStore(empty_db).close()
    code, out, _ = _run_cli(monkeypatch, capsys, "report", "--db", empty_db)
    assert code == 0
    assert "Confirmed: 0" in out
    assert "None recorded." in out


# ---------------------------------------------------------------------------
# 4. `lasr status --pretty` and `lasr sessions list --pretty`
# ---------------------------------------------------------------------------


def test_status_pretty_and_default_backward_compat(tmp_path, monkeypatch, capsys):
    status_file = tmp_path / "lasr-status.json"
    payload = {
        "run_id": "run-stat-1",
        "updated_at": 1735300000.0,
        "elapsed_seconds": 95.4,
        "stop_reason": "",
        "llm_calls": 8,
        "tool_calls": 21,
        "input_tokens": 1400,
        "output_tokens": 350,
        "findings": 2,
        "held_findings": 1,
        "cost_usd": 0.0456,
        "degraded": True,
        "per_role": {
            "planner": {
                "model": "gpt-4o",
                "llm_calls": 2,
                "input_tokens": 400,
                "output_tokens": 100,
            },
            "worker": {
                "model": "gpt-4o-mini",
                "llm_calls": 6,
                "input_tokens": 1000,
                "output_tokens": 250,
            },
        },
        "intents": [
            {
                "id": "i1",
                "title": "Enumerate auth endpoints\x1b[31m",
                "status": "done",
                "attempts": 1,
                "facts_written": 3,
            },
            {
                "id": "i2",
                "title": "Check IDOR on /api/orders",
                "status": "running",
                "attempts": 1,
                "facts_written": 0,
            },
        ],
        "alerts": ["Rate limit observed on host"],
    }
    raw_text = json.dumps(payload)
    status_file.write_text(raw_text, encoding="utf-8")

    # Omitting --pretty preserves exact raw output.
    code, out, _ = _run_cli(monkeypatch, capsys, "status", status_file)
    assert code == 0 and out.strip() == raw_text

    # --pretty renders aligned tables, badges, timing, findings, spend.
    code, out, _ = _run_cli(monkeypatch, capsys, "status", status_file, "--pretty")
    assert code == 0
    assert "run-stat-1" in out
    assert "[RUNNING]" in out
    assert "[DEGRADED]" in out
    assert "2024-12-27 11:46:40Z" in out
    assert "1m 35s" in out
    assert "2 confirmed / 1 held" in out
    assert "$0.0456" in out
    assert "8 llm / 21 tool" in out
    assert "planner" in out and "gpt-4o-mini" in out
    assert "[DONE]" in out and "Enumerate auth endpoints\\x1b[31m" in out
    assert "Rate limit observed on host" in out

    # Minimal status file works cleanly too.
    minimal = tmp_path / "min.json"
    minimal.write_text('{"status": "running"}', encoding="utf-8")
    code, out, _ = _run_cli(monkeypatch, capsys, "status", minimal, "--pretty")
    assert code == 0 and "[RUNNING]" in out

    # Invalid JSON fails cleanly with exit 2.
    bad = tmp_path / "bad.json"
    bad.write_text("{bad", encoding="utf-8")
    code, _, err = _run_cli(monkeypatch, capsys, "status", bad, "--pretty")
    assert code == 2 and "lasr status:" in err


def test_sessions_list_pretty_and_default_backward_compat(tmp_path, monkeypatch, capsys):
    db, _ = _seed_report_db(tmp_path, run_id="run-a")
    store = EventStore(db)
    store.append(
        "hunt.started",
        {
            "run_id": "run-b",
            "mode": "single",
            "goal": "Check CORS headers",
            "target": "http://127.0.0.1:8766",
            "scope": ["127.0.0.1"],
        },
    )
    store.append(
        "hunt.finding",
        {
            "run_id": "run-b",
            "id": "fb1",
            "title": "Permissive CORS",
            "severity": "low",
            "status": "held",
        },
    )
    store.close()

    # Default output (without --pretty) remains strict JSON list.
    code, out, _ = _run_cli(monkeypatch, capsys, "sessions", "list", "--db", db)
    assert code == 0
    runs = json.loads(out)
    assert [r["run_id"] for r in runs] == ["run-b", "run-a"]

    # --pretty renders aligned table with badges, timestamps/elapsed, findings, spend.
    code, out, _ = _run_cli(
        monkeypatch, capsys, "sessions", "list", "--db", db, "--pretty"
    )
    assert code == 0
    assert "LASR Sessions (2 run(s))" in out
    assert "run-a" in out and "run-b" in out
    assert "[FINISHED]" in out and "[INTERRUPTED]" in out
    assert "42.7s" in out
    assert "1 / 2" in out  # run-a: 1 confirmed, 2 held
    assert "0 / 1" in out  # run-b: 0 confirmed, 1 held
    assert "$0.0125" in out
    assert "Check CORS headers" in out

    # Empty DB prints friendly message.
    empty_db = tmp_path / "empty-sess.db"
    EventStore(empty_db).close()
    code, out, _ = _run_cli(
        monkeypatch, capsys, "sessions", "list", "--db", empty_db, "--pretty"
    )
    assert code == 0 and "No hunt sessions found." in out


# ---------------------------------------------------------------------------
# 5. `lasr hunt --explain` / `--dry-run` / `--explain-json`
# ---------------------------------------------------------------------------


def test_hunt_explain_is_in_target_group_and_runs_zero_network_or_llm(
    tmp_path, monkeypatch, capsys
):
    parser = cli.build_parser()
    hunt_help = cli_ux._subcommand_parsers(parser)["hunt"].format_help()
    assert "--explain" in hunt_help and "--dry-run" in hunt_help
    assert "--explain-json" in hunt_help
    assert re.search(r"(?ms)Target & Scope:.*?--explain", hunt_help)

    # Guarantee neither engine nor provider nor network is invoked.
    def _boom(*args, **kwargs):
        raise AssertionError("network/LLM/engine must not run during --explain")

    monkeypatch.setattr(cli, "TeamEngine", _boom)
    monkeypatch.setattr(cli, "HuntEngine", _boom)
    monkeypatch.setattr(cli, "_provider_from_spec", _boom)
    monkeypatch.setattr(cli, "OpenAICompatibleProvider", _boom)

    monkeypatch.setenv("LASR_LLM_API_KEY", "sk-super-secret-explain-key-12345")
    monkeypatch.setenv("LASR_LLM_MODEL", "gpt-4o")

    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "http": {
                    "allow_methods": ["GET", "HEAD"],
                    "max_requests_total": 100,
                },
                "program": {
                    "name": "Acme Security",
                    "scanner_allowed": False,
                    "max_rps": 3.0,
                },
            }
        ),
        encoding="utf-8",
    )
    roe_path = tmp_path / "roe.json"
    roe_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "engagement_id": "eng-ux-42",
                "authorized_by": "owner",
                "valid_from": "2025-01-01T00:00:00Z",
                "valid_until": "2030-01-01T00:00:00Z",
                "allowed_hosts": ["127.0.0.1", "*.app.test"],
                "allowed_methods": ["GET", "POST"],
                "allowed_path_prefixes": ["/"],
                "allowed_tools": ["http_request", "add_note"],
                "approval_required_tools": ["shell"],
            }
        ),
        encoding="utf-8",
    )

    # Loopback target + loopback scope resolves effective=allow.
    code, out, err = _run_cli(
        monkeypatch,
        capsys,
        "hunt",
        "--target",
        "http://127.0.0.1:8766",
        "--scope",
        "localhost",
        "--goal",
        "Audit auth flow",
        "--workers",
        "3",
        "--policy",
        policy_path,
        "--roe",
        roe_path,
        "--secret-header",
        "X-Api-Key: topsecret-header-val-999",
        "--explain",
    )
    assert code == 0, err
    assert "sk-super-secret-explain-key-12345" not in out
    assert "topsecret-header-val-999" not in out
    assert "http://127.0.0.1:8766 (loopback)" in out
    assert "127.0.0.1, localhost" in out
    assert "team (workers=3" in out
    assert "Approval Mode:" in out and "effective=allow" in out
    # scanner_allowed=False caps max_rps to <= 1.0 and concurrency=1
    assert "max_rps=1.0" in out
    assert "scope_allowlist" in out
    assert "policy_gate" in out
    assert "roe_contract" in out
    assert "ttda_guard" in out
    assert "never_list" in out

    # --dry-run alias and --explain-json (adding non-loopback scope flips effective=ask).
    code, out, err = _run_cli(
        monkeypatch,
        capsys,
        "hunt",
        "--target",
        "http://127.0.0.1:8766",
        "--scope",
        "api.app.test",
        "--goal",
        "Audit auth flow",
        "--workers",
        "3",
        "--policy",
        policy_path,
        "--roe",
        roe_path,
        "--secret-header",
        "X-Api-Key: topsecret-header-val-999",
        "--dry-run",
        "--explain-json",
    )
    assert code == 0, err
    assert "sk-super-secret-explain-key-12345" not in out
    assert "topsecret-header-val-999" not in out
    plan = json.loads(out)
    assert plan["explain"] is True and plan["valid"] is True
    assert plan["target"] == "http://127.0.0.1:8766"
    assert plan["target_classification"] == "production"
    assert plan["scope"] == ["127.0.0.1", "api.app.test"]
    assert plan["mode"] == "team" and plan["workers"] == 3
    assert plan["approval"]["effective_mode"] == "ask"
    assert plan["pacing"]["max_rps"] == 1.0
    assert plan["policy"]["active"] is True
    assert plan["roe"]["active"] is True and plan["roe"]["window_status"] == "active"
    assert plan["secret_header_names"] == ["X-Api-Key"]
    assert plan["providers"]["planner"]["model"] == "gpt-4o"
    assert {g["gate"] for g in plan["safety_gates"]} >= {
        "scope_allowlist", "approval_gate", "policy_gate", "roe_contract",
        "ttda_guard", "never_list", "sandbox", "host_pacer",
    }


def test_hunt_explain_production_target_signed_bundle_and_validation_errors(
    tmp_path, monkeypatch, capsys
):
    store = ProviderStore()
    store.add(
        ProviderProfile(
            name="local-test",
            base_url="http://127.0.0.1:11434/v1",
            model="llama3.1",
        ),
        make_default=True,
    )

    # Production target with auto approval resolves effective_mode=ask.
    code, out, err = _run_cli(
        monkeypatch,
        capsys,
        "hunt",
        "--target",
        "https://app.example.test",
        "--mode",
        "single",
        "--explain-json",
    )
    assert code == 0, err
    plan = json.loads(out)
    assert plan["target_classification"] == "production"
    assert plan["approval"]["configured_mode"] == "auto"
    assert plan["approval"]["effective_mode"] == "ask"
    assert plan["mode"] == "single" and plan["workers"] == 1
    assert any("goal" in w for w in plan["warnings"])

    # Production target rejects approval_mode=allow.
    code, _, err = _run_cli(
        monkeypatch,
        capsys,
        "hunt",
        "--target",
        "https://app.example.test",
        "--goal",
        "g",
        "--approval-mode",
        "allow",
        "--explain",
    )
    assert code == 2 and "production target rejects approval mode 'allow'" in err

    # Signed policy bundle verification works offline.
    monkeypatch.setenv("LASR_BUNDLE_HMAC_KEY", "bundle-hmac-secret-test")
    bundle_path = tmp_path / "bundle.json"
    bundle = sign_bundle(
        {
            "policy": {"http": {"deny_methods": ["DELETE"]}},
            "roe": {
                "schema_version": 1,
                "engagement_id": "signed-eng",
                "valid_from": "2025-01-01T00:00:00Z",
                "valid_until": "2030-01-01T00:00:00Z",
                "allowed_hosts": ["127.0.0.1"],
                "allowed_methods": ["GET"],
                "allowed_path_prefixes": ["/"],
                "allowed_tools": ["http_request"],
            },
        },
        hmac_key="bundle-hmac-secret-test",
    )
    write_bundle(bundle, bundle_path)
    code, out, err = _run_cli(
        monkeypatch,
        capsys,
        "hunt",
        "--target",
        "http://127.0.0.1:8766",
        "--goal",
        "g",
        "--policy-bundle",
        bundle_path,
        "--explain-json",
    )
    assert code == 0, err
    plan = json.loads(out)
    assert plan["policy"]["deny_methods"] == ["DELETE"]
    assert plan["roe"]["engagement_id"] == "signed-eng"

    # Target outside RoE fails cleanly.
    code, _, err = _run_cli(
        monkeypatch,
        capsys,
        "hunt",
        "--target",
        "http://localhost:8766",
        "--goal",
        "g",
        "--policy-bundle",
        bundle_path,
        "--explain",
    )
    assert code == 2 and "not allowed by RoE" in err

    # Missing scope, invalid policy file, unknown provider, and missing resume DB fail.
    code, _, err = _run_cli(monkeypatch, capsys, "hunt", "--goal", "g", "--explain")
    assert code == 2 and "scope is empty" in err

    code, _, err = _run_cli(
        monkeypatch,
        capsys,
        "hunt",
        "--target",
        "http://127.0.0.1:8766",
        "--goal",
        "g",
        "--policy",
        tmp_path / "missing-policy.json",
        "--explain",
    )
    assert code == 2 and "policy/RoE validation failed" in err

    code, _, err = _run_cli(
        monkeypatch,
        capsys,
        "hunt",
        "--target",
        "http://127.0.0.1:8766",
        "--goal",
        "g",
        "--provider",
        "does-not-exist",
        "--explain",
    )
    assert code == 2 and "unknown provider profile" in err

    missing_db = tmp_path / "never-created.db"
    code, _, err = _run_cli(
        monkeypatch,
        capsys,
        "hunt",
        "--db",
        missing_db,
        "--resume",
        "r1",
        "--explain",
    )
    assert code == 2 and "does not exist" in err
    assert not missing_db.exists()

    # Expired RoE records a clear warning and window_status="expired".
    expired_roe = tmp_path / "expired-roe.json"
    expired_roe.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "engagement_id": "expired-eng",
                "valid_from": "2020-01-01T00:00:00Z",
                "valid_until": "2021-01-01T00:00:00Z",
                "allowed_hosts": ["127.0.0.1"],
                "allowed_methods": ["GET"],
                "allowed_path_prefixes": ["/"],
                "allowed_tools": ["http_request"],
            }
        ),
        encoding="utf-8",
    )
    code, out, err = _run_cli(
        monkeypatch,
        capsys,
        "hunt",
        "--target",
        "http://127.0.0.1:8766",
        "--goal",
        "g",
        "--roe",
        expired_roe,
        "--explain-json",
    )
    assert code == 0, err
    exp_plan = json.loads(out)
    assert exp_plan["roe"]["window_status"] == "expired"
    assert any("expired" in w for w in exp_plan["warnings"])

    # --resume --explain reconstructs target/goal/mode from existing DB without mutating it.
    resume_db, _ = _seed_report_db(tmp_path, run_id="resume-ux-1")
    before_store = EventStore(resume_db)
    before_count = len(before_store.list_events(limit=1000))
    before_store.close()
    code, out, err = _run_cli(
        monkeypatch,
        capsys,
        "hunt",
        "--db",
        resume_db,
        "--resume",
        "resume-ux-1",
        "--explain-json",
    )
    assert code == 0, err
    res_plan = json.loads(out)
    assert res_plan["resume_run_id"] == "resume-ux-1"
    assert res_plan["goal"] == "Verify auth and access controls"
    assert res_plan["target"] == TARGET
    after_store = EventStore(resume_db)
    assert len(after_store.list_events(limit=1000)) == before_count
    after_store.close()


def test_interactive_terminal_approver_and_flag(monkeypatch):
    import io
    from types import SimpleNamespace
    from lasr.cli_ux import InteractiveTerminalApprover
    from lasr.llm_judge import resolve_approval_approver

    monkeypatch.setenv("LASR_LLM_API_KEY", "secret-inline-token-xyz")
    out = io.StringIO()
    yes_approver = InteractiveTerminalApprover(
        input_stream=io.StringIO("y\n"), output_stream=out)
    assert yes_approver({
        "tool": "http_request", "risk_level": "medium", "role": "worker",
        "intent_id": "i1",
        "arguments": {"url": "https://app.test", "token": "secret-inline-token-xyz"},
    }) is True
    assert "secret-inline-token-xyz" not in out.getvalue()
    assert "[LASR approval]" in out.getvalue()

    # Empty/EOF or "n" fails closed.
    assert InteractiveTerminalApprover(
        input_stream=io.StringIO("n\n"), output_stream=io.StringIO())(
        {"tool": "shell", "risk_level": "high", "arguments": {}}) is False
    assert InteractiveTerminalApprover(
        input_stream=io.StringIO(""), output_stream=io.StringIO())(
        {"tool": "shell", "risk_level": "high", "arguments": {}}) is False

    # resolve_approval_approver selects InteractiveTerminalApprover when enabled.
    fake_control = SimpleNamespace(
        approvals=SimpleNamespace(approver=lambda _p: False))
    cfg = SimpleNamespace(approval_judge=False, interactive_approval=True)
    chosen = resolve_approval_approver(cfg, fake_control, None)
    assert isinstance(chosen, InteractiveTerminalApprover)

    parser = cli.build_parser()
    parsed = parser.parse_args([
        "hunt", "--target", "http://127.0.0.1:8766", "--goal", "g",
        "--interactive-approval",
    ])
    assert parsed.interactive_approval is True
