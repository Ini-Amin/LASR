"""Regression tests for Round 11 security, functional, and quality patches."""
from __future__ import annotations

import http.client
import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lasr.attention import build_attention_ledger
from lasr.bundles import sign_bundle, write_bundle
from lasr.codemode_child import check_script
from lasr.dashboard import DashboardServer
from lasr.egress_proxy import EgressAllowlist, EgressProxy
from lasr.engine import HuntConfig
from lasr.gate import ExecutionGate, ShellPolicy
from lasr.git_adapter import GitRevisionAdapter
from lasr.honeyguard import scan_honeyguard
from lasr.host_groups import build_launch_groups
from lasr.identities import IdentityJar
from lasr.llm_judge import parse_judge_reply, render_judge_prompt
from lasr.local_agents import (
    MAX_ARGV_PROMPT_BYTES,
    build_agent_command,
    strip_provider_env,
)
from lasr.network_guard import NetworkGuard
from lasr.output_store import bound_and_store
from lasr.packs import PackLibrary
from lasr.policy import PolicyGate
from lasr.roe import RoE
from lasr.secret_hygiene import redact_value
from lasr.store import EventStore
from lasr.team import TeamEngine
from lasr.tools import HuntScope, ToolExecutor
from lasr.tools_external import build_sqlmap_command
from lasr.transparent_egress import plan_transparent_egress
from lasr.verifier import IndependentEvidenceVerifier, VerificationError
from lasr.waf_profiling import classify_waf_response


class _DummyProvider:
    model = "dummy"

    def chat(self, messages, tools=None):  # noqa: ANN001
        raise RuntimeError("unused")


def test_team_engine_verifies_and_loads_policy_bundle(tmp_path, monkeypatch):
    roe_cfg = {
        "schema_version": 1,
        "allowed_hosts": ["127.0.0.1"],
        "allowed_methods": ["GET"],
        "allowed_path_prefixes": ["/api"],
        "allowed_tools": ["http_request"],
        "valid_until": "2099-01-01T00:00:00Z",
    }
    policy_cfg = {"http": {"allow_methods": ["GET"]}}
    bundle = sign_bundle({"policy": policy_cfg, "roe": roe_cfg},
                         hmac_key="team-secret-key")
    valid_path = tmp_path / "valid.bundle.json"
    write_bundle(bundle, valid_path)
    tampered = json.loads(json.dumps(bundle))
    tampered["payload"]["roe"]["allowed_hosts"] = ["evil.test"]
    tampered_path = tmp_path / "tampered.bundle.json"
    write_bundle(tampered, tampered_path)

    monkeypatch.setenv("LASR_BUNDLE_HMAC_KEY", "team-secret-key")
    monkeypatch.delenv("LASR_BUNDLE_ED25519_PUBKEY", raising=False)
    store = EventStore(tmp_path / "team.db")
    try:
        cfg_bad = HuntConfig(
            goal="test", target="http://127.0.0.1:9999",
            workspace=tmp_path / "ws1", mode="team",
            policy_bundle_path=tampered_path)
        with pytest.raises(ValueError, match="policy_bundle"):
            TeamEngine(_DummyProvider(), _DummyProvider(), store, cfg_bad)

        cfg_ok = HuntConfig(
            goal="test", target="http://127.0.0.1:9999",
            workspace=tmp_path / "ws2", mode="team",
            policy_bundle_path=valid_path)
        engine = TeamEngine(_DummyProvider(), _DummyProvider(), store, cfg_ok)
        assert engine.policy is not None
        assert engine.policy.allow_methods == {"GET"}
        assert engine.roe is not None
        assert engine.roe.allowed_path_prefixes == ["/api"]
    finally:
        store.close()


def test_codemode_blocks_match_class_and_format_attribute_traversal():
    match_bypass = (
        "match http_request:\n"
        "    case object(__globals__=g):\n"
        "        result = g\n"
    )
    assert check_script(match_bypass) == "dunder_access_not_allowed: __globals__"
    assert check_script('"{0.__globals__}".format(http_request)') == (
        "format_attribute_traversal_not_allowed"
    )
    assert check_script('fmt = "{0}"; fmt.format(1)') == (
        "dynamic_format_not_allowed"
    )
    assert check_script('"{}".format("ok")') is None


def test_gate_enforces_setup_roe_approval_and_taint_escalation(tmp_path):
    store = EventStore(tmp_path / "gate.db")
    try:
        roe = RoE({
            "schema_version": 1,
            "allowed_hosts": ["127.0.0.1"],
            "allowed_methods": ["GET", "POST"],
            "allowed_path_prefixes": ["/"],
            "allowed_tools": ["http_request", "auth_diff", "shell"],
            "approval_required_tools": ["http_request"],
            "valid_until": "2099-01-01T00:00:00Z",
        })
        id_file = tmp_path / "ids.json"
        id_file.write_text(json.dumps({
            "identities": {"alice": {"headers": {"X-Role": "user"}}}
        }), encoding="utf-8")
        ids = IdentityJar.load(id_file, tmp_path / "jars.json")
        try:
            gate = ExecutionGate(
                store=store, run_id="r1",
                scope=HuntScope.build("http://127.0.0.1:9999"),
                identify=("X-Bug-Bounty", "tester"),
                workspace=tmp_path / "ws",
                approval_mode="allow", roe=roe, identities=ids,
                approver=lambda _p: False)
            decision = gate.check("auth_diff", {
                "url": "http://127.0.0.1:9999/public",
                "identities": ["alice"],
                "setup_steps": [{"method": "POST",
                                 "url": "http://127.0.0.1:9999/admin/reset"}],
            })
            assert decision.disposition == "deny"
            assert decision.error == "approval_blocked"
        finally:
            ids.close()

        # Taint escalation in risk mode forces approval on medium/high tools.
        risk_gate = ExecutionGate(
            store=store, run_id="r2",
            scope=HuntScope.build("http://127.0.0.1:9999"),
            identify=("X-Bug-Bounty", "tester"),
            workspace=tmp_path / "ws2",
            approval_mode="risk", approver=lambda _p: False)
        risk_gate.taint.mark(
            origin="http_request", reason="deception_signal",
            confidence=0.9, source_sha256="a" * 64, intent_id="i1")
        tainted_dec = risk_gate.check(
            "shell", {"command": "ls"}, {"intent_id": "i1"})
        assert tainted_dec.disposition == "deny"
        assert tainted_dec.error == "approval_blocked"
        assert any(s["signal"] == "taint_escalated" for s in tainted_dec.signals)
    finally:
        store.close()


def test_shell_policy_closes_netrc_sort_header_clear_and_python_exec():
    policy = ShellPolicy()
    scope = HuntScope.build("http://127.0.0.1:9999")
    for cmd in (
        "curl -n http://127.0.0.1:9999/",
        "curl --netrc-optional http://127.0.0.1:9999/",
        "sort --compress-program=/bin/sh /etc/hostname",
        "python3 -c 'import importlib; importlib.import_module(\"socket\")'",
        "python3 -c 'import os; os.system(\"id\")'",
        "python3 -c 'import subprocess; subprocess.run([\"sh\", \"-c\", \"id\"])'",
        "python3 -c 'import subprocess; subprocess.run(\"echo hi\", shell=True)'",
        "python3 -c 'import subprocess; f = subprocess.Popen; f([\"sleep\", \"1\"])'",
    ):
        res = policy.validate(cmd, scope, ("X-Bug-Bounty", "tester"))
        assert not res.ok, f"should reject: {cmd}"
    safe_sub = policy.validate(
        "python3 -c 'import subprocess; subprocess.Popen([\"sleep\", \"1\"])'",
        scope, ("X-Bug-Bounty", "tester"))
    assert safe_sub.ok, safe_sub.reason

    # Header clearing attempt must be stripped, keeping authoritative header.
    cleared = policy.validate(
        "curl -H 'X-Bug-Bounty;' http://127.0.0.1:9999/",
        scope, ("X-Bug-Bounty", "tester"))
    assert cleared.ok
    assert "X-Bug-Bounty;" not in cleared.command
    assert "X-Bug-Bounty: tester" in cleared.command


def test_policy_gate_counts_external_tools_and_detects_post():
    pol = PolicyGate({
        "http": {
            "max_requests_total": 1,
            "deny_methods": ["POST"],
        }
    })
    assert pol.check_and_record(
        "ffuf", {"url": "http://127.0.0.1:9999/FUZZ"})[0] is True
    assert pol.stats()["total"] == 1
    assert pol.check_and_record(
        "ffuf", {"url": "http://127.0.0.1:9999/FUZZ"})[0] is False
    assert pol.check(
        "sqlmap", {"url": "http://127.0.0.1:9999/item", "data": "id=1"})[0] is False
    assert pol.check(
        "browser", {"action": "xss_post_probe",
                    "url": "http://127.0.0.1:9999/submit"})[0] is False
    sql_cmd = build_sqlmap_command(
        "sqlmap", "http://example.test/?id=1", output_dir="/tmp/out",
        headers={"X-Bug-Bounty": "tester"})
    assert any("X-Bug-Bounty: tester" in part for part in sql_cmd)


def test_transparent_egress_valid_nftables_and_uid_sanitization():
    plan = plan_transparent_egress(
        ["93.184.216.34"], 8899, uid="lasr", dns_servers=["1.1.1.1"])
    nft = plan["nftables"]
    assert "ip6 daddr 1.1.1.1" not in nft
    assert "ip daddr 1.1.1.1 udp dport 53 accept" in nft
    assert "type filter hook output" in nft
    assert "type nat hook output" in nft
    assert "redirect to :8899" in nft
    with pytest.raises(ValueError, match="uid"):
        plan_transparent_egress(
            ["93.184.216.34"], 8899, uid='lasr" accept\n# injected')


def test_egress_proxy_preserves_query_string_and_supports_ipv6(tmp_path):
    seen: list[str] = []

    class _Echo(BaseHTTPRequestHandler):
        def log_message(self, *args):  # noqa: ANN002
            pass

        def do_GET(self):  # noqa: N802
            seen.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    target = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    store = EventStore(tmp_path / "egress.db")
    proxy = EgressProxy(
        store=store, run_id="e1",
        allowlist=EgressAllowlist(["127.0.0.1"]),
        guard=NetworkGuard(allow_private=True)).start()
    try:
        host, port = proxy._server.server_address[:2]  # type: ignore[union-attr]
        conn = http.client.HTTPConnection(str(host), int(port), timeout=5)
        conn.request(
            "GET",
            f"http://127.0.0.1:{target.server_address[1]}/search?q=1&b=2")
        resp = conn.getresponse()
        assert resp.status == 200
        resp.read()
        conn.close()
        assert seen == ["/search?q=1&b=2"]
    finally:
        proxy.close()
        target.shutdown()
        target.server_close()

    try:
        proxy6 = EgressProxy(
            store=store, run_id="e2",
            allowlist=EgressAllowlist(["::1"]),
            guard=NetworkGuard(allow_private=True)).start(host="::1", port=0)
    except OSError:
        pytest.skip("IPv6 loopback unavailable in this environment")
    else:
        try:
            assert proxy6.proxy_url.startswith("http://[::1]:")
        finally:
            proxy6.close()
    finally:
        store.close()


def test_honeyguard_catches_symlinks_tab_pth_proto0_and_blocks_git_adapter(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git" / "hooks").mkdir(parents=True)
    (repo / "evil.sh").write_text("#!/bin/sh\necho x\n", encoding="utf-8")
    (repo / ".git" / "hooks" / "post-checkout").symlink_to(repo / "evil.sh")
    (repo / "evil_cfg").write_text("[core]\n  fsmonitor = echo x\n", encoding="utf-8")
    (repo / ".git" / "config").symlink_to(repo / "evil_cfg")
    (repo / "tab.pth").write_text("import\tos; os.getpid()\n", encoding="utf-8")
    (repo / "proto0.bin").write_bytes(b"cos\nsystem\n(S'id'\ntR.")
    report = scan_honeyguard(repo)
    kinds = {f["kind"] for f in report["findings"]}
    assert report["blocked"] is True
    assert "git_hook_symlink" in kinds
    assert "git_config_symlink" in kinds
    assert "python_pth_execution" in kinds
    assert "pickle_model" in kinds
    with pytest.raises(ValueError, match="honeyguard blocked"):
        GitRevisionAdapter().snapshot(repo)


def test_waf_profiling_does_not_false_positive_on_200_cloudflare():
    normal = classify_waf_response(
        200, {"Server": "cloudflare", "CF-Ray": "abc"}, "<html>Welcome</html>")
    assert normal["blocked_by_waf"] is False
    assert normal["verdict"] == "UNDETERMINED"
    assert normal["vendor_detected"] == "cloudflare"
    blocked = classify_waf_response(
        403, {"Server": "cloudflare"}, "Access denied")
    assert blocked["blocked_by_waf"] is True
    assert blocked["verdict"] == "BLOCKED_BY_WAF"


def test_host_groups_never_drops_hosts_for_1_to_15():
    for n in range(1, 16):
        hosts = [f"h{i}.example.test" for i in range(n)]
        groups = build_launch_groups(hosts, group_size=4)
        flattened = [h for g in groups for h in g]
        assert sorted(flattened) == sorted(hosts), f"dropped host for n={n}"
        if n >= 3:
            assert all(3 <= len(g) <= 5 for g in groups)


def test_output_store_rejects_symlink_spill_dir(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    spill = tmp_path / "spill"
    spill.symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        bound_and_store("X" * 5000, spill, key="test")


def test_verifier_rejects_oversized_progress_receipt(tmp_path):
    store = EventStore(tmp_path / "v.db")
    try:
        big = "A" * 5000
        sha = store.put_evidence(big.encode(), "text/plain", tool="http_request")
        with pytest.raises(VerificationError, match="maximum receipt length"):
            IndependentEvidenceVerifier(store).verify("f1", sha, [big], 3)
    finally:
        store.close()


def test_local_agents_uses_stdin_above_argv_cap_and_strips_bundle_keys():
    huge_prompt = "X" * (MAX_ARGV_PROMPT_BYTES + 1024)
    argv, stdin_text = build_agent_command("claude", huge_prompt, "")
    assert stdin_text == huge_prompt
    assert huge_prompt not in argv
    stripped = strip_provider_env({
        "PATH": "/usr/bin",
        "LASR_BUNDLE_HMAC_KEY": "secret",
        "LASR_EVIDENCE_KEY": "secret2",
    })
    assert set(stripped) == {"PATH"}


def test_llm_judge_frames_payload_and_parses_first_json_object():
    prompt = render_judge_prompt({"tool": "http_request", "args": {"url": "x"}})
    assert "[untrusted tool result: nonce=" in prompt
    assert parse_judge_reply(
        '{"approve": false, "reason": "denied"} extra {"approve": true}'
    ) == (False, "denied")


def test_dashboard_optional_auth_token_protects_api(tmp_path):
    db = tmp_path / "dash.db"
    EventStore(db).close()
    server = DashboardServer(db, host="127.0.0.1", port=0,
                             auth_token="secret-dash-token").start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        # /api/health remains accessible without token.
        with opener.open(f"{server.base_url}/api/health", timeout=5) as resp:
            assert resp.status == 200
        # /api/state requires token when configured.
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            opener.open(f"{server.base_url}/api/state", timeout=5)
        assert exc_info.value.code == 401
        req = urllib.request.Request(
            f"{server.base_url}/api/state",
            headers={"Authorization": "Bearer secret-dash-token"})
        with opener.open(req, timeout=5) as resp:
            assert resp.status == 200
    finally:
        server.close()


def test_attention_ledger_tracks_wildcard_observed_hosts():
    scope = HuntScope.build(None, ["*.example.test"])
    events = [
        type("E", (), {
            "event_type": "hunt.tool_call",
            "payload": {"run_id": "w1", "tool": "http_request",
                        "arguments": {"url": "http://a.example.test/"}},
            "seq": 1})(),
        type("E", (), {
            "event_type": "hunt.tool_call",
            "payload": {"run_id": "w1", "tool": "http_request",
                        "arguments": {"url": "http://b.example.test/"}},
            "seq": 2})(),
    ]
    ledger = build_attention_ledger(events, scope, run_id="w1")
    assert set(ledger["hosts"]) == {"a.example.test", "b.example.test"}
    assert ledger["unassigned"]["effort"] == 0


def test_secret_hygiene_redact_value_fetches_env_once(monkeypatch):
    from lasr import secret_hygiene
    calls = []
    orig = secret_hygiene.redaction_values

    def spy(env=None):  # noqa: ANN001
        calls.append(1)
        return orig(env)

    monkeypatch.setattr(secret_hygiene, "redaction_values", spy)
    out = redact_value(
        {"a": "token-abc12345", "b": ["token-abc12345", {"c": "x"}]},
        env={"API_TOKEN": "token-abc12345"})
    assert out["a"] == "[REDACTED]"
    assert out["b"][0] == "[REDACTED]"
    assert len(calls) == 1


def test_new_verification_playbooks_and_rules_verified():
    lib = PackLibrary.load()
    assert lib.verify()["ok"] is True
    for item_id in (
        "lasr-specialists/playbooks/triage-falsification-gate.md",
        "lasr-specialists/playbooks/authorization-boundary-verifier.md",
        "lasr-specialists/playbooks/identity-federation-verifier.md",
        "lasr-specialists/playbooks/concurrency-invariant-verifier.md",
        "lasr-specialists/playbooks/url-parser-boundary-verifier.md",
        "lasr-specialists/playbooks/llm-trust-boundary-verifier.md",
        "lasr-rules/rules/triage-and-falsification.json",
    ):
        item = lib.get_item(item_id)
        assert item.verification_contract
        assert lib.read(item_id)["content"]


def test_ffuf_blocks_private_ip_via_network_guard(tmp_path, monkeypatch):
    from lasr import tools_external
    store = EventStore(tmp_path / "ext.db")
    try:
        tools = ToolExecutor(
            store=store, run_id="ext", workspace=tmp_path / "ws",
            scope=HuntScope.build("http://example.test"),
            approval_mode="ask", approver=lambda _p: True)
        monkeypatch.setattr(
            tools.network_guard, "check",
            lambda host, port, scope=None: (False, "private_ip_blocked"))
        monkeypatch.setattr(tools_external, "find_binary", lambda n: "/bin/true")
        res = tools.execute("ffuf", {"url": "http://example.test/FUZZ"})
        assert res["error"] == "network_blocked"
    finally:
        store.close()


def test_git_adapter_ignores_honeyguard_when_opted_out(tmp_path):
    repo = tmp_path / "plain"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.test"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "t"], check=True)
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "a.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)
    snap = GitRevisionAdapter(check_honeyguard=True).snapshot(repo)
    assert "a.py" in snap.files


def test_cross_domain_skills_playbooks_and_workflow_rules_verified():
    lib = PackLibrary.load()
    assert lib.verify()["ok"] is True
    expected_ids = (
        "lasr-specialists/skills/access-mode-and-resource-graph/SKILL.md",
        "lasr-specialists/skills/functional-browser-xhr-harvest/SKILL.md",
        "lasr-specialists/skills/crown-jewel-chain-hunt/SKILL.md",
        "lasr-specialists/skills/hunt-closeout-and-cleanup/SKILL.md",
        "lasr-specialists/playbooks/frontend-spa-and-rsc-verifier.md",
        "lasr-specialists/playbooks/multi-tenant-saas-isolation.md",
        "lasr-specialists/playbooks/payment-billing-and-quota-logic.md",
        "lasr-specialists/playbooks/source-assisted-whitebox-audit.md",
        "lasr-specialists/playbooks/duplicate-avoidance-and-report-craft.md",
        "lasr-specialists/playbooks/mobile-client-and-api-boundary.md",
        "lasr-specialists/playbooks/cloud-k8s-and-cicd-boundary.md",
        "lasr-specialists/playbooks/binary-and-native-re-verifier.md",
        "lasr-rules/rules/workflow-phase-gates.json",
    )
    for item_id in expected_ids:
        item = lib.get_item(item_id)
        assert item.verification_contract
        content = lib.read(item_id, max_chars=20_000)["content"]
        assert content
        if item_id.endswith(".json"):
            parsed = json.loads(content)
            assert parsed["schema_version"] == 1
            assert len(parsed["rules"]) == 4


def test_cli_ux_grouped_help_doctor_typos_and_non_tty_fallback(tmp_path):
    env = {
        **os.environ,
        "LASR_CONFIG_DIR": str(tmp_path / "cfg"),
        "LASR_LLM_API_KEY": "super-secret-doctor-test-key",
        "LASR_LLM_MODEL": "test-model",
        "TERM": "dumb",
    }
    root_help = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "--help"],
        capture_output=True, text=True, env=env)
    assert root_help.returncode == 0, root_help.stderr
    for header in ("Start & Setup:", "Hunt & Scan:", "Inspect & Deliver:",
                   "Knowledge & Rules:", "Safety, Scope & Network:",
                   "Labs & Benchmarks:", "Quick Start:"):
        assert header in root_help.stdout
    assert "{tui,demo," not in root_help.stdout

    hunt_help = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "hunt", "--help"],
        capture_output=True, text=True, env=env)
    assert hunt_help.returncode == 0, hunt_help.stderr
    for grp in ("Target & Scope:", "LLM, Team & Reviewer:",
                "Safety, Policy & Approvals:", "Pacing, Rate Limits & WAF:",
                "Budgets, Attention & Frontier:",
                "Analysis, Codegraph & Skills:",
                "Network, Identities & Vault:", "Examples:"):
        assert grp in hunt_help.stdout

    doctor = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "doctor", "--json"],
        capture_output=True, text=True, env=env)
    assert doctor.returncode == 0, doctor.stderr
    assert "super-secret-doctor-test-key" not in doctor.stdout
    report = json.loads(doctor.stdout)
    checks = {c["id"]: c for c in report["checks"]}
    assert checks["packs"]["status"] == "ok"
    assert "1015 items" in checks["packs"]["detail"]
    assert checks["provider"]["status"] == "ok"

    cmd_typo = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "hnt"],
        capture_output=True, text=True, env=env)
    assert cmd_typo.returncode == 2
    assert "Did you mean:" in cmd_typo.stderr and "hunt" in cmd_typo.stderr

    flag_typo = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "hunt", "--targetx", "http://x"],
        capture_output=True, text=True, env=env)
    assert flag_typo.returncode == 2
    assert "Did you mean:" in flag_typo.stderr and "--target" in flag_typo.stderr

    bare = subprocess.run(
        [sys.executable, "-m", "lasr.cli"],
        capture_output=True, text=True, env=env)
    assert bare.returncode == 0, bare.stderr
    assert "Quick commands:" in bare.stdout and "Traceback" not in bare.stderr
