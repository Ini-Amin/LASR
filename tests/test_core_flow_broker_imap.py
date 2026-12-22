"""Tests for core 5-stage hunt flow, out-of-repo credential broker, and read-only IMAP."""
from __future__ import annotations

import email.message
import io
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from lasr import cli
from lasr.browser import BrowserTool
from lasr.credential_broker import (
    CredentialBroker,
    HeaderEntry,
    MailboxConfig,
    OperatorVault,
    ProgramProfile,
    ToolCredential,
    VaultSecurityError,
)
from lasr.engine import HuntConfig, HuntEngine
from lasr.gate import ShellPolicy
from lasr.hunt_flow import FLOW_STAGES
from lasr.imap_client import (ReadOnlyImapClient, _quote_mailbox, _uid_key,
                              parse_rfc822_message)
from lasr.llm import ScriptedProvider, text_response, tool_call_response
from lasr.network_guard import NetworkGuard
from lasr.proxy import RecordingProxy
from lasr.secret_hygiene import secret_values
from lasr.store import EventStore
from lasr.team import TeamEngine
from lasr.tools import HuntScope, ToolExecutor


def _raw_email(
    *,
    sender: str,
    to: str,
    subject: str,
    body: str,
    html_body: str = "",
    message_id: str = "",
    in_reply_to: str = "",
    references: str = "",
    date: str = "Mon, 21 Dec 2026 10:00:00 +0000",
) -> bytes:
    msg = email.message.EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = date
    if message_id:
        msg["Message-ID"] = message_id
    if in_reply_to:
        msg["In-Reply-To"] = in_reply_to
    if references:
        msg["References"] = references
    msg.set_content(body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    return msg.as_bytes()


class _FakeImapConnection:
    """Hermetic fake IMAP connection enforcing read-only select and BODY.PEEK[]."""

    def __init__(self, raw_messages: list[bytes], *, expected_user: str, expected_pass: str):
        self.raw_messages = raw_messages
        self.expected_user = expected_user
        self.expected_pass = expected_pass
        self.logged_in = False
        self.selected_readonly: list[tuple[str, bool]] = []
        self.fetch_specs: list[str] = []
        self.logged_out = False

    def login(self, user: str, password: str) -> tuple[str, list[bytes]]:
        if user != self.expected_user or password != self.expected_pass:
            raise RuntimeError("AUTHENTICATIONFAILED")
        self.logged_in = True
        return "OK", [b"Logged in"]

    def select(self, mailbox: str = "INBOX", readonly: bool = False) -> tuple[str, list[bytes]]:
        assert readonly is True, "IMAP client MUST always select read-only"
        self.selected_readonly.append((mailbox, readonly))
        return "OK", [str(len(self.raw_messages)).encode()]

    def search(self, _charset: Any, _criterion: str) -> tuple[str, list[bytes]]:
        ids = " ".join(str(i + 1) for i in range(len(self.raw_messages))).encode()
        return "OK", [ids]

    def fetch(self, msg_id: bytes, spec: str) -> tuple[str, list[Any]]:
        assert "PEEK" in spec.upper(), "IMAP fetch must use BODY.PEEK[] (read-only)"
        self.fetch_specs.append(spec)
        idx = int(msg_id.decode()) - 1
        return "OK", [(b"1 (BODY[] {100})", self.raw_messages[idx])]

    def logout(self) -> tuple[str, list[bytes]]:
        self.logged_out = True
        return "BYE", [b"logout"]


def test_vault_enforces_outside_repo_mode_600_and_never_leaks_secrets(tmp_path: Path):
    # Path inside a git repository MUST be refused.
    fake_repo = tmp_path / "repo"
    (fake_repo / ".git").mkdir(parents=True)
    with pytest.raises(VaultSecurityError, match="git repository"):
        OperatorVault(fake_repo / "vault.json")

    vault_path = tmp_path / "outside" / "vault.json"
    vault = OperatorVault(vault_path)
    vault.set_header("X-HackerOne-Research", "researcher-handle")
    vault.set_header("X-Program-Token", "secret-hdr-token-998877", secret=True)
    vault.set_credential(ToolCredential(
        name="shodan",
        env_var="SHODAN_API_KEY",
        tools=("shodan", "subfinder"),
        value="shodan-raw-secret-123456",
        description="Shodan recon key",
    ))
    vault.set_mailbox(MailboxConfig(
        name="bb_inbox",
        host="imap.example.test",
        username="researcher@example.test",
        password="imap-app-password-998877",
        plus_address_template="researcher+{tag}@example.test",
        triager_senders=("hackerone.com", "security@acme.test"),
    ))
    vault.set_program(ProgramProfile(
        slug="acme-h1",
        name="Acme Bug Bounty",
        target="https://app.acme.test",
        scope=("*.acme.test",),
        identify="X-Bug-Bounty: researcher-handle",
        headers=(
            HeaderEntry("X-Program-Scope", "authorized", secret=False),
            HeaderEntry("X-Program-Auth", "prog-auth-secret-445566", secret=True),
        ),
        credential_names=("shodan",),
        mailbox="bb_inbox",
    ))

    assert (vault_path.stat().st_mode & 0o777) == 0o600
    assert (vault_path.parent.stat().st_mode & 0o777) == 0o700

    status_json = json.dumps(vault.public_status())
    for raw_secret in (
        "secret-hdr-token-998877",
        "shodan-raw-secret-123456",
        "imap-app-password-998877",
        "prog-auth-secret-445566",
    ):
        assert raw_secret not in status_json


def test_credential_broker_scoped_injection_exfil_block_masking_and_codemode_isolation(
    tmp_path: Path,
):
    shodan_secret = "shodan-super-secret-xyz987"
    github_secret = "ghp_secret_github_token_1234567890"
    broker = CredentialBroker(
        credentials=(
            ToolCredential(
                name="shodan",
                env_var="SHODAN_API_KEY",
                tools=("python3",),
                value=shodan_secret,
            ),
            ToolCredential(
                name="github",
                env_var="GITHUB_TOKEN",
                tools=("gh",),
                value=github_secret,
            ),
        ),
        headers=(
            HeaderEntry("X-Program-Tag", "bb-tag", secret=False),
            HeaderEntry("X-Secret-Header", "hdr-secret-value-556677", secret=True),
        ),
    )
    try:
        # Agent/subagent metadata never exposes raw values.
        meta = broker.agent_metadata()
        meta_text = json.dumps(meta) + "\n" + broker.prompt_block()
        assert shodan_secret not in meta_text
        assert github_secret not in meta_text
        assert "hdr-secret-value-556677" not in meta_text
        assert meta["subagent_raw_access"] is False
        assert any(c["env_var"] == "SHODAN_API_KEY" and c["present"] is True
                   for c in meta["credentials"])

        # Scoped per-tool injection only matches declared tools.
        env_py, names_py = broker.env_for_shell_command("python3 -c 'print(1)'")
        assert names_py == ["SHODAN_API_KEY"]
        assert env_py == {"SHODAN_API_KEY": shodan_secret}
        assert "GITHUB_TOKEN" not in env_py

        env_ls, names_ls = broker.env_for_shell_command("ls -la")
        assert env_ls == {} and names_ls == []

        # Env-dumping and explicit var-expansion commands get ZERO secrets.
        for exfil_cmd in (
            "env",
            "printenv",
            "echo $SHODAN_API_KEY",
            "python3 -c 'import os; print(os.environ)'",
            "cat /proc/self/environ",
        ):
            env_bad, names_bad = broker.env_for_shell_command(exfil_cmd)
            assert env_bad == {} and names_bad == [], f"leaked on {exfil_cmd}"

        # Through ToolExecutor:
        # 1) credential_status returns metadata only.
        # 2) Passing raw secret in tool arguments is blocked by gate.
        # 3) Shell tool masks any echoed secret in stdout, evidence, and events.
        # 4) Codemode child never gets raw secret env vars.
        store = EventStore(tmp_path / "broker.db")
        try:
            executor = ToolExecutor(
                store=store,
                run_id="r-broker",
                workspace=tmp_path / "ws",
                scope=HuntScope(["127.0.0.1"]),
                credential_broker=broker,
            )
            status_res = executor.execute("credential_status", {}, {"role": "worker"})
            assert shodan_secret not in json.dumps(status_res)
            assert status_res["subagent_raw_access"] is False

            # Gate denies raw secret in tool arguments.
            denied = executor.execute(
                "add_note",
                {"text": f"leaked key {shodan_secret}"},
                {"role": "worker"},
            )
            assert denied.get("error") == "operator_secret_blocked"

            # Direct _shell invocation with a command whose output contains the secret
            # must mask stdout, stderr, and evidence blob.
            shell_res = executor._shell(
                {"command": "python3 -c \"import os; print('KEY=' + os.getenv('SHODAN_API_KEY', ''))\""},
                {"role": "worker"},
            )
            assert shodan_secret not in shell_res["stdout"]
            assert "[REDACTED]" in shell_res["stdout"]
            assert shell_res.get("broker_injected_vars") == ["SHODAN_API_KEY"]
            ev_blob = store.get_evidence(shell_res["evidence_sha256"])
            assert ev_blob is not None
            assert shodan_secret.encode() not in ev_blob

            # Codemode child must NOT receive broker secrets and can read credential_status metadata.
            cm = executor.execute(
                "execute_code",
                {"code": "result = credential_status()\nprint(result['subagent_raw_access'])"},
                {"role": "worker"},
            )
            assert cm.get("error") is None
            assert shodan_secret not in json.dumps(cm)
            assert cm["result"]["subagent_raw_access"] is False
        finally:
            store.close()
    finally:
        broker.close()

    # After close(), runtime secrets are cleanly unregistered.
    assert shodan_secret not in secret_values().values()


def test_multi_headers_enforced_across_http_shell_proxy_and_browser(tmp_path: Path):
    seen_headers: list[dict[str, str]] = []

    class EchoHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen_headers.append({k.lower(): v for k, v in self.headers.items()})
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            pass

    srv = HTTPServer(("127.0.0.1", 0), EchoHandler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    broker = CredentialBroker(
        headers=(
            HeaderEntry("X-HackerOne-Research", "amin-h1", secret=False),
            HeaderEntry("X-Program-Secret", "prog-secret-token-7788", secret=True),
        ),
    )
    store = EventStore(tmp_path / "hdrs.db")
    try:
        port = srv.server_address[1]
        browser = BrowserTool(
            store=store, run_id="r-hdr", workspace=tmp_path / "ws",
            scope=HuntScope(["127.0.0.1"]),
        )
        executor = ToolExecutor(
            store=store,
            run_id="r-hdr",
            workspace=tmp_path / "ws",
            scope=HuntScope(["127.0.0.1"]),
            identify=("X-Bug-Bounty", "Ini-Amin"),
            credential_broker=broker,
            browser=browser,
            network_guard=NetworkGuard(allow_private=True),
        )
        # Browser tool receives full operator headers.
        assert browser.extra_headers["X-HackerOne-Research"] == "amin-h1"
        assert browser.extra_headers["X-Program-Secret"] == "prog-secret-token-7788"

        # HTTP request enforces all headers and ignores model override attempts.
        res = executor.execute(
            "http_request",
            {
                "url": f"http://127.0.0.1:{port}/api",
                "headers": {
                    "X-HackerOne-Research": "spoofed",
                    "X-Bug-Bounty": "spoofed",
                    "X-Custom": "ok",
                },
            },
            {"role": "worker"},
        )
        assert res["status"] == 200
        assert seen_headers[-1]["x-bug-bounty"] == "Ini-Amin"
        assert seen_headers[-1]["x-hackerone-research"] == "amin-h1"
        assert seen_headers[-1]["x-program-secret"] == "prog-secret-token-7788"
        assert seen_headers[-1]["x-custom"] == "ok"

        # Exchange blob masks secret broker header value.
        ex_blob = store.get_evidence(res["exchange_evidence_sha256"])
        assert ex_blob is not None
        assert b"prog-secret-token-7788" not in ex_blob

        # Shell curl receives non-secret operator headers only (never secret CLI args).
        pol = ShellPolicy().validate(
            f"curl -H 'X-HackerOne-Research: spoof' http://127.0.0.1:{port}/api",
            HuntScope(["127.0.0.1"]),
            ("X-Bug-Bounty", "Ini-Amin"),
            extra_headers=broker.non_secret_headers(),
        )
        assert pol.ok
        assert "X-HackerOne-Research: amin-h1" in pol.command
        assert "X-Bug-Bounty: Ini-Amin" in pol.command
        assert "spoof" not in pol.command
        assert "prog-secret-token-7788" not in pol.command

        # RecordingProxy also enforces extra_headers on proxied HTTP traffic.
        proxy = RecordingProxy(
            store=store, run_id="r-hdr", scope=HuntScope(["127.0.0.1"]),
            identify=("X-Bug-Bounty", "Ini-Amin"),
            extra_headers={"X-HackerOne-Research": "amin-h1"},
            network_guard=NetworkGuard(allow_private=True),
        ).start()
        try:
            executor.proxy_url = proxy.url
            res2 = executor.execute(
                "http_request",
                {"url": f"http://127.0.0.1:{port}/proxied"},
                {"role": "worker"},
            )
            assert res2["status"] == 200
            assert seen_headers[-1]["x-hackerone-research"] == "amin-h1"
        finally:
            proxy.close()
        browser.close()
    finally:
        store.close()
        broker.close()
        srv.shutdown()
        srv.server_close()


def test_readonly_imap_otp_links_and_triager_thread_dedup_and_status(tmp_path: Path):
    raw_messages = [
        _raw_email(
            sender="noreply@app.acme.test",
            to="researcher+lasr-signup1@example.test",
            subject="Verify your Acme test account (2026)",
            body=(
                "Welcome! Your verification code is 849201.\n"
                "Or confirm here: https://app.acme.test/verify?token=tok123"
            ),
            html_body=(
                "<p>Code: <b>849201</b></p>"
                "<a href='https://app.acme.test/verify?token=tok123'>Verify</a>"
            ),
            message_id="<verify-1@app.acme.test>",
            date="Mon, 21 Dec 2026 10:01:00 +0000",
        ),
        _raw_email(
            sender="notifications@hackerone.com",
            to="researcher@example.test",
            subject="[Acme] Report #123456: IDOR on /api/orders",
            body="Thank you for your report #123456. We have received your submission.",
            message_id="<h1-1@hackerone.com>",
            date="Mon, 21 Dec 2026 10:05:00 +0000",
        ),
        _raw_email(
            sender="triage@hackerone.com",
            to="researcher@example.test",
            subject="Re: [Acme] Report #123456: IDOR on /api/orders",
            body="Your report #123456 status changed to Triaged! We successfully reproduced it.",
            message_id="<h1-2@hackerone.com>",
            in_reply_to="<h1-1@hackerone.com>",
            references="<h1-1@hackerone.com>",
            date="Mon, 21 Dec 2026 11:00:00 +0000",
        ),
        _raw_email(
            sender="triage@hackerone.com",
            to="researcher@example.test",
            subject="Re: [Acme] Report #123456: IDOR on /api/orders",
            body="Acme awarded a bounty of $1,500 for report #123456!",
            message_id="<h1-3@hackerone.com>",
            in_reply_to="<h1-2@hackerone.com>",
            references="<h1-1@hackerone.com> <h1-2@hackerone.com>",
            date="Mon, 21 Dec 2026 12:00:00 +0000",
        ),
        _raw_email(
            sender="support@bugcrowd.com",
            to="researcher@example.test",
            subject="Submission BC-9988 needs more information",
            body="Hi researcher, please provide reproduction steps for BC-9988.",
            message_id="<bc-1@bugcrowd.com>",
            date="Mon, 21 Dec 2026 12:30:00 +0000",
        ),
    ]
    created_conns: list[_FakeImapConnection] = []

    def factory(cfg: MailboxConfig, _timeout: float) -> _FakeImapConnection:
        conn = _FakeImapConnection(
            raw_messages, expected_user="researcher@example.test",
            expected_pass="imap-secret-pass-42",
        )
        created_conns.append(conn)
        return conn

    mb = MailboxConfig(
        name="bb_inbox",
        host="imap.example.test",
        username="researcher@example.test",
        password="imap-secret-pass-42",
        plus_address_template="researcher+lasr-{tag}@example.test",
    )
    client = ReadOnlyImapClient(mb, connection_factory=factory)

    # Confirm strictly read-only surface (no send/reply methods).
    assert not hasattr(client, "send")
    assert not hasattr(client, "reply")
    assert not hasattr(client, "send_email")

    # Connection test & alias.
    conn_test = client.test_connection()
    assert conn_test["ok"] is True
    assert conn_test["read_only"] is True
    assert conn_test["auto_reply_allowed"] is False
    assert conn_test["send_requires_operator_approval"] is True
    assert "imap-secret-pass-42" not in json.dumps(conn_test)

    alias = client.generate_alias("signup1")
    assert alias["alias"] == "researcher+lasr-signup1@example.test"

    # OTP & verification link extraction (ignoring calendar year 2026).
    scope = HuntScope(["app.acme.test"])
    ver = client.find_verification(
        to_address="researcher+lasr-signup1@example.test",
        since_seconds=0,
        scope=scope,
    )
    assert ver["found"] is True
    assert ver["read_only"] is True
    assert ver["_untrusted"] is True
    match = ver["matches"][0]
    assert "849201" in match["otp_codes"]
    assert "2026" not in match["otp_codes"]
    assert any(
        link["url"] == "https://app.acme.test/verify?token=tok123"
        and link["kind"] == "verification"
        and link["in_scope"] is True
        for link in match["verification_links"]
    )

    # Triager thread deduplication + status extraction + idempotent store sync.
    store = EventStore(tmp_path / "imap.db")
    try:
        first_sync = client.sync_triager_updates(store=store, run_id="run-imap")
        assert first_sync["read_only"] is True
        assert first_sync["auto_reply_allowed"] is False
        assert first_sync["send_requires_operator_approval"] is True
        assert first_sync["thread_count"] == 2
        assert first_sync["new_message_count"] == 4

        by_sub = {t["submission_id"]: t for t in first_sync["threads"]}
        h1 = by_sub["123456"]
        assert h1["platform"] == "hackerone"
        assert h1["message_count"] == 3
        assert h1["status"] == "bounty_awarded"
        assert h1["bounty_amount"] == "$1,500"
        assert h1["action_required"] is False

        bc = by_sub["BC-9988"]
        assert bc["platform"] == "bugcrowd"
        assert bc["message_count"] == 1
        assert bc["status"] == "needs_more_info"
        assert bc["action_required"] is True

        # Second sync must deduplicate all already-recorded messages.
        second_sync = client.sync_triager_updates(store=store, run_id="run-imap")
        assert second_sync["thread_count"] == 2
        assert second_sync["new_message_count"] == 0

        # Agent tools via ToolExecutor work and tag output _untrusted.
        executor = ToolExecutor(
            store=store, run_id="run-imap", workspace=tmp_path / "ws",
            scope=scope, imap_client=client,
        )
        t_alias = executor.execute("inbox_alias", {"tag": "acct2"}, {"role": "worker"})
        assert t_alias["alias"] == "researcher+lasr-acct2@example.test"
        t_ver = executor.execute(
            "inbox_find_verification",
            {"to_address": "researcher+lasr-signup1@example.test", "since_seconds": 0},
            {"role": "worker"},
        )
        assert t_ver["found"] is True and t_ver["_untrusted"] is True
        t_tri = executor.execute("inbox_triager_updates", {}, {"role": "worker"})
        assert t_tri["thread_count"] == 2 and t_tri["new_message_count"] == 0
        assert t_tri["_untrusted"] is True
    finally:
        store.close()

    assert all(all(ro for _, ro in conn.selected_readonly) for conn in created_conns)


def test_five_stage_core_hunt_flow_team_and_single_with_deterministic_verify_and_draft(
    tmp_path: Path,
):
    state_box = {"vuln_body": b'{"leak":"LEAKED_INTERNAL_RECORD"}', "hits": 0}

    class LabHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            state_box["hits"] += 1
            if self.path == "/robots.txt":
                body = b"User-agent: *\nDisallow: /api/secret\n"
                ctype = "text/plain"
            elif self.path == "/api/secret":
                body = state_box["vuln_body"]
                ctype = "application/json"
            else:
                body = b'{"status":"baseline"}'
                ctype = "application/json"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            pass

    srv = HTTPServer(("127.0.0.1", 0), LabHandler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        port = srv.server_address[1]
        base = f"http://127.0.0.1:{port}"
        vault_path = tmp_path / "vault.json"
        vault = OperatorVault(vault_path)
        vault.set_credential(ToolCredential(
            name="shodan", env_var="SHODAN_API_KEY", tools=("shodan",),
            value="shodan-top-secret-flow-999",
        ))
        vault.set_program(ProgramProfile(
            slug="lab",
            name="Local Lab Program",
            target=base,
            identify="X-Bug-Bounty: flow-tester",
            headers=(
                HeaderEntry("X-Program-Tag", "lab-run", secret=False),
                HeaderEntry("X-Program-Secret", "secret-hdr-flow-888", secret=True),
            ),
            credential_names=("shodan",),
        ))

        # 1) Full TeamEngine run with all 5 stages: recon -> hunt -> verify -> judge -> draft_report
        db_team = tmp_path / "team.db"
        store = EventStore(db_team)
        try:
            baseline_sha = store.put_evidence(
                b'{"status":"baseline"}', "application/json",
                run_id="flow", tool="http_request", tool_call_id="c-base")
            # Pre-seed proving blob so scripted worker can record a valid finding with replay_request.
            proof_sha = store.put_evidence(
                b'{"leak":"LEAKED_INTERNAL_RECORD"}', "application/json",
                run_id="flow", tool="http_request", tool_call_id="c-proof",
            )
            planner = ScriptedProvider(responses=[
                tool_call_response("add_intent", {
                    "title": "Check /api/secret",
                    "instruction": f"Fetch {base}/api/secret and record finding.",
                    "reason": "Discovered in recon bootstrap.",
                }, call_id="p1"),
                text_response("queued"),
                tool_call_response("conclude", {
                    "summary": "Verified secret endpoint.", "goal_proven": True,
                }, call_id="p2"),
            ], model="planner-m")
            worker = ScriptedProvider(responses=[
                tool_call_response("http_request", {
                    "method": "GET", "url": f"{base}/api/secret",
                }, call_id="w1"),
                tool_call_response("record_finding", {
                    "title": "Unauthenticated secret disclosure",
                    "severity": "high",
                    "verified": True,
                    "evidence": "LEAKED_INTERNAL_RECORD",
                    "verification_method": "replay",
                    "evidence_sha256": proof_sha,
                    "evidence_quote": "LEAKED_INTERNAL_RECORD",
                    "caller_privilege": "anonymous",
                    "upstream_verified": True,
                    "stubbed_components": [],
                    "negative_control_sha256": baseline_sha,
                    "replay_request": {"method": "GET", "url": f"{base}/api/secret"},
                }, call_id="w2"),
                text_response("done"),
            ], model="worker-m")
            reviewer = ScriptedProvider(responses=[
                text_response(json.dumps({"reviews": [{
                    "finding_id": "any",
                    "verdict": "uphold",
                    "reasons": ["confirmed"],
                    "confidence": 0.95,
                }]})),
            ], model="reviewer-m")

            cfg = HuntConfig(
                goal="Audit secret endpoint",
                target=base,
                workspace=tmp_path / "ws-team",
                vault_path=vault_path,
                program_slug="lab",
                auto_recon=True,
                max_rounds=3,
                workers=1,
                frontier_gate_conclude=False,
            )
            engine = TeamEngine(
                planner, worker, store, cfg, reviewer_provider=reviewer,
            )
            summary = engine.run()

            assert summary.status == "finished"
            assert summary.pipeline["order"] == list(FLOW_STAGES)
            stages = summary.pipeline["stages"]
            assert stages["recon"]["status"] == "completed"
            assert stages["recon"]["details"]["surface"]["bootstrapped"] is True
            assert stages["hunt"]["status"] == "finished"
            assert stages["verify"]["status"] == "completed"
            assert stages["verify"]["details"]["verified"] == 1
            assert stages["verify"]["details"]["replayed"] == 1
            assert stages["judge"]["status"] == "completed"
            assert stages["draft_report"]["status"] == "completed"
            assert summary.draft_report["written"] is True
            assert summary.draft_report["redacted"] is True

            # Stage events recorded in chronological order.
            started_stages = [
                e.payload["stage"]
                for e in store.events_by_type("flow.stage.started")
            ]
            assert started_stages == list(FLOW_STAGES)

            # Draft report files exist with mode 0600 and ZERO leaked secrets.
            md_path = Path(summary.draft_report["markdown_path"])
            json_path = Path(summary.draft_report["json_path"])
            assert md_path.is_file() and (md_path.stat().st_mode & 0o777) == 0o600
            assert json_path.is_file() and (json_path.stat().st_mode & 0o777) == 0o600
            draft_text = md_path.read_text(encoding="utf-8") + json_path.read_text(encoding="utf-8")
            assert "shodan-top-secret-flow-999" not in draft_text
            assert "secret-hdr-flow-888" not in draft_text
            assert "Unauthenticated secret disclosure" in draft_text

            # Prompts sent to planner/worker/reviewer never contain raw secrets!
            all_prompts = json.dumps(planner.calls + worker.calls + reviewer.calls)
            assert "shodan-top-secret-flow-999" not in all_prompts
            assert "secret-hdr-flow-888" not in all_prompts
            assert "SHODAN_API_KEY (present" in all_prompts
        finally:
            store.close()

        # 2) Single-mode HuntEngine with reviewer disabled still runs Stage 3 verify
        # and downgrades a finding whose replay no longer matches!
        state_box["vuln_body"] = b'{"status":"fixed"}'
        db_single = tmp_path / "single.db"
        store2 = EventStore(db_single)
        try:
            baseline2 = store2.put_evidence(
                b'{"status":"baseline"}', "application/json",
                run_id="single", tool="http_request", tool_call_id="c-base")
            stale_proof = store2.put_evidence(
                b'{"leak":"OLD_STALE_SECRET"}', "application/json",
                run_id="single", tool="http_request", tool_call_id="c-proof")
            single_provider = ScriptedProvider(responses=[
                tool_call_response("record_finding", {
                    "title": "Stale finding",
                    "severity": "medium",
                    "verified": True,
                    "evidence": "OLD_STALE_SECRET",
                    "verification_method": "replay",
                    "evidence_sha256": stale_proof,
                    "evidence_quote": "OLD_STALE_SECRET",
                    "caller_privilege": "anonymous",
                    "upstream_verified": True,
                    "stubbed_components": [],
                    "negative_control_sha256": baseline2,
                    "replay_request": {"method": "GET", "url": f"{base}/api/secret"},
                }, call_id="s1"),
                text_response("finished"),
            ], model="single-m")
            cfg2 = HuntConfig(
                goal="Verify stale finding",
                target=base,
                mode="single",
                workspace=tmp_path / "ws-single",
                reviewer_enabled=False,
            )
            sum2 = HuntEngine(single_provider, store2, cfg2).run()
            assert sum2.pipeline["stages"]["verify"]["details"]["downgraded"] == 1
            assert sum2.findings == []
            assert len(sum2.held_findings) == 1
            assert "replay verification failed" in sum2.held_findings[0]["held_reason"]
            assert sum2.pipeline["stages"]["judge"]["status"] == "skipped"
            assert sum2.pipeline["stages"]["draft_report"]["status"] == "completed"
        finally:
            store2.close()
    finally:
        srv.shutdown()
        srv.server_close()


def test_vault_and_imap_cli_commands_never_echo_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
):
    vault_file = tmp_path / "cli-vault.json"

    def run_cli(argv: list[str], stdin_text: str = "") -> dict[str, Any] | list[Any]:
        monkeypatch.setattr(sys, "argv", ["lasr", *argv])
        monkeypatch.setattr(sys, "stdin", io.StringIO(stdin_text))
        cli.main()
        return json.loads(capsys.readouterr().out)

    cred_out = run_cli(
        ["vault", "--vault", str(vault_file), "cred", "set", "shodan",
         "--env-var", "SHODAN_API_KEY", "--tools", "shodan,subfinder", "--value-stdin"],
        stdin_text="cli-secret-shodan-777777\n",
    )
    assert isinstance(cred_out, dict)
    assert cred_out["present"] is True
    assert "cli-secret-shodan-777777" not in json.dumps(cred_out)

    mb_out = run_cli(
        ["vault", "--vault", str(vault_file), "mailbox", "set", "bb",
         "--host", "imap.example.test", "--username", "me@example.test",
         "--password-stdin", "--plus-template", "me+lasr-{tag}@example.test"],
        stdin_text="cli-imap-password-888888\n",
    )
    assert isinstance(mb_out, dict)
    assert mb_out["read_only"] is True
    assert "cli-imap-password-888888" not in json.dumps(mb_out)

    prog_out = run_cli([
        "vault", "--vault", str(vault_file), "program", "set", "acme",
        "--target", "https://app.acme.test",
        "--scope", "*.acme.test",
        "--identify", "X-Bug-Bounty: cli-user",
        "--header", "X-Program: acme",
        "--secret-header", "X-Program-Key: cli-hdr-secret-999999",
        "--creds", "shodan",
        "--mailbox", "bb",
    ])
    assert isinstance(prog_out, dict)
    assert "cli-hdr-secret-999999" not in json.dumps(prog_out)

    alias_out = run_cli([
        "imap", "--vault", str(vault_file), "alias", "--mailbox", "bb", "--tag", "u1",
    ])
    assert isinstance(alias_out, dict)
    assert alias_out["alias"] == "me+lasr-u1@example.test"

    status_out = run_cli(["vault", "--vault", str(vault_file), "status"])
    assert isinstance(status_out, dict)
    status_dump = json.dumps(status_out)
    assert "cli-secret-shodan-777777" not in status_dump
    assert "cli-imap-password-888888" not in status_dump
    assert "cli-hdr-secret-999999" not in status_dump
    assert status_out["mode"] == "0o600"


def test_unknown_charset_does_not_break_parsing():
    raw = (b"Subject: charset probe\r\n"
           b"Content-Type: text/plain; charset=\"x-not-a-charset\"\r\n"
           b"\r\nhello body\r\n")
    parsed = parse_rfc822_message(raw, uid="1")
    assert "hello body" in parsed.text_body


def test_mailbox_names_are_quoted_and_uids_sort_numerically():
    assert _quote_mailbox("INBOX") == "INBOX"
    assert _quote_mailbox("Bug Bounty/Reports") == '"Bug Bounty/Reports"'
    assert _quote_mailbox('has"quote') == '"has\\"quote"'
    assert sorted(["10", "9", "2"], key=_uid_key) == ["2", "9", "10"]
