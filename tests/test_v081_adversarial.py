"""v0.8.1: adversarial regression suite + agent-surface contract tests.

The audit's critical/high classes (codemode escapes, shell/gate bypasses,
verifier spoofing, redirect/scope leaks, low-DoS paths) get permanent
fail-closed assertions, and the MCP surface has a contract test so a
capability can no longer exist without being described to the agent.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from lasr import codemode_child
from lasr.delivery import build_delivery
from lasr.gate import ShellPolicy
from lasr.harness import HarnessAdapter, HarnessScopeError
from lasr.harness_mcp import TOOLS, TOOLSET_PROFILES
from lasr.store import EventStore
from lasr.tools import HuntScope
from lasr.verifier import VerificationError, IndependentEvidenceVerifier


# -- codemode sandbox regressions ---------------------------------------------


def test_codemode_rejects_escape_primitives() -> None:
    cases = [
        ("import os\nos.system('id')", "import_not_allowed: os"),
        ("x = 1\ny = x.gi_frame", "attribute_not_allowed: gi_frame"),
        ("x = 1\ny = x.f_globals", "attribute_not_allowed: f_globals"),
        ("print(getattr(os, 'system'))", "name_not_allowed: getattr"),
        ("__import__('os')", "name_not_allowed: __import__"),
        ("eval('1+1')", "name_not_allowed: eval"),
        ("x = [].__subclasses__", "dunder_access_not_allowed"),
    ]
    for code, expected in cases:
        reason = codemode_child.check_script(code)
        assert reason is not None, f"code not rejected: {code}"
        assert expected in reason, f"{code!r} -> {reason}"

    assert codemode_child.check_script("import json\nprint('ok')") is None
    assert codemode_child.check_script("import math\nprint(math.sqrt(4))") is None


def test_codemode_format_traversal_is_rejected() -> None:
    reason = codemode_child.check_script("print('{x.__class__}'.format(x=1))")
    assert reason is not None
    assert "format" in reason or "attribute" in reason


def test_codemode_str_subclass_import_is_not_a_plain_str() -> None:
    # safe_import requires type(name) is str exactly; a str subclass with a
    # lying __hash__/__eq__ cannot pass ALLOWED_IMPORTS.
    import inspect

    src = inspect.getsource(codemode_child)
    assert "type(name) is not str" in src
    assert "type(req) is not str" in src
    assert "import_not_allowed" in src


# -- verifier spoofing (REP-2 / REP-3) ----------------------------------------


def test_verifier_rejects_quote_only_in_request_metadata(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "lasr.db")
    try:
        marker = "MAGIC_QUOTE_MARKER_xyz"
        doc = {
            "request_url": f"http://app.example.test/admin?token={marker}",
            "request_headers": {"Authorization": f"Bearer {marker}"},
            "status": 200,
            "body": "public landing page, nothing sensitive here",
        }
        sha = store.put_evidence(
            json.dumps(doc).encode("utf-8"),
            "application/json", tool="harness_http_observation")
        verifier = IndependentEvidenceVerifier(store)
        with pytest.raises(VerificationError):
            verifier.verify("f-admin-1", sha, [marker], 3)
        # Legit: quote that genuinely is in the target body IS accepted.
        doc2 = dict(doc)
        doc2["body"] = f"target response containing {marker}"
        sha2 = store.put_evidence(
            json.dumps(doc2).encode("utf-8"),
            "application/json", tool="harness_http_observation")
        result = verifier.verify("f-admin-2", sha2, [marker], 3)
        assert result.proof_level == 3
        assert result.quotes == (marker,)
    finally:
        store.close()


def test_delivery_downgrades_verify_stage_failure(tmp_path: Path) -> None:
    store = EventStore(tmp_path / "delivery.db")
    try:
        body = json.dumps({"body": "evidence marker"}).encode("utf-8")
        sha = store.put_evidence(body, "text/plain")
        store.append("hunt.finding", {
            "id": "f1", "title": "Reflected XSS in search",
            "severity": "medium", "status": "confirmed",
            "evidence_sha256": sha, "evidence_quote": "evidence marker",
            "proof_event_id": "proof-f1",
        })
        store.append("finding.verified", {
            "finding_id": "f1", "verified": False,
            "reasons": ["verify_stage_downgrade simulated"],
        })
        built = build_delivery(store)
        confirmed_ids = [f["id"] for f in built.get("findings", [])]
        assert "f1" not in confirmed_ids
        held = {f["id"]: f for f in built.get("held_findings", [])}
        assert "f1" in held
        assert held["f1"]["status"] == "held"
        assert held["f1"].get("proof_event_id", "") == ""
    finally:
        store.close()


# -- shell/gate regressions ----------------------------------------------------


def test_shell_policy_rejects_process_substitution_and_request_target() -> None:
    scope = HuntScope.build("http://127.0.0.1:8000")
    identify = ("X-Bug-Bounty", "ini-amin")
    policy = ShellPolicy()

    res = policy.validate("cat <(curl http://out-of-scope.invalid/x)",
                          scope, identify)
    assert res.ok is False
    assert "process_substitution" in res.reason or "substitution" in res.error

    res2 = policy.validate(
        "curl --request-target=/admin http://127.0.0.1:8000/health",
        scope, identify)
    assert res2.ok is False

    res3 = policy.validate("python3 -c 'import so'+'cket'", scope, identify)
    assert res3.ok is False


def test_shell_policy_blocks_config_file_secrets_and_allows_plain_curl() -> None:
    scope = HuntScope.build("http://127.0.0.1:8000")
    identify = ("X-Bug-Bounty", "ini-amin")
    res = ShellPolicy().validate(
        "curl -sS http://127.0.0.1:8000/health", scope, identify)
    # Plain in-scope curl must be allowed; the emitted command is forced to
    # --no-config so ~/.curlrc / wget2rc cannot read or replace headers.
    assert res.ok is True, res
    # -q / --no-config must appear so ~/.curlrc / wget2rc are never read
    assert "-q" in res.command or "--no-config" in res.command


# -- MCP agent-surface contract -------------------------------------------------


def _description(tool_name: str) -> str:
    return next(t for t in TOOLS if t["name"] == tool_name)["description"]


def _browser_handler_names() -> set[str]:
    import inspect

    from lasr.browser import BrowserTool

    src = inspect.getsource(BrowserTool.execute)
    return set(re.findall(r'"([a-z_]+)":\s*self\._', src))


def test_every_browser_handler_is_documented_in_mcp_description() -> None:
    desc = _description("observe_browser")
    missing = sorted(name for name in _browser_handler_names()
                     if name not in desc)
    assert not missing, f"browser actions missing from MCP docs: {missing}"


def test_create_run_documents_scope_flags() -> None:
    desc = _description("create_run")
    for flag in ("allow_subdomains", "allow_traversal_tests"):
        assert flag in desc, f"create_run docs miss {flag}"


def test_toolsets_are_valid_and_arsenal_is_everywhere() -> None:
    tool_names = {t["name"] for t in TOOLS}
    for profile, names in TOOLSET_PROFILES.items():
        assert set(names) <= tool_names, profile
        for required in ("payload_lookup", "compose_payload",
                         "exploit_payloads", "research_knowledge"):
            assert required in names, f"{required} not in {profile}"
