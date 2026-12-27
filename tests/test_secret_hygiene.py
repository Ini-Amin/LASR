"""Short-secret redaction and boundary matching tests."""
from __future__ import annotations

import pytest

from lasr.redaction import finalize_report_draft
from lasr.secret_hygiene import (
    contains_operator_secret,
    redact_secrets,
    register_runtime_secrets,
    secret_values,
    unregister_runtime_secrets,
)


def test_short_env_secret_is_redacted_with_token_boundaries(monkeypatch):
    monkeypatch.setenv("LASR_TEST_SHORT_API_KEY", "hunter2")
    assert secret_values().get("LASR_TEST_SHORT_API_KEY") == "hunter2"
    assert redact_secrets("key=hunter2 ok") == "key=[REDACTED] ok"
    # Short values only match whole tokens, never inside longer words.
    assert redact_secrets("hunter2x") == "hunter2x"
    assert redact_secrets("prehunter2") == "prehunter2"
    assert contains_operator_secret("key=hunter2") == (
        "LASR_TEST_SHORT_API_KEY")
    assert contains_operator_secret("key=hunter2x") is None


def test_common_literals_are_not_treated_as_secrets(monkeypatch):
    monkeypatch.setenv("LASR_TEST_BOOL_SECRET", "true")
    assert "LASR_TEST_BOOL_SECRET" not in secret_values()
    assert redact_secrets('{"x": true}') == '{"x": true}'


def test_tiny_env_secret_warns_and_is_skipped(monkeypatch):
    monkeypatch.setenv("LASR_TEST_TINY_API_KEY", "abc")
    with pytest.warns(RuntimeWarning, match="shorter than 4"):
        values = secret_values()
    assert "LASR_TEST_TINY_API_KEY" not in values
    assert redact_secrets("abc def") == "abc def"


def test_runtime_secret_minimum_length():
    registered = register_runtime_secrets({
        "vault_secret": "abcd",
        "bool_secret": "true",
    })
    try:
        assert registered == {"vault_secret": "abcd"}
        assert redact_secrets("x abcd y") == "x [REDACTED] y"
        assert redact_secrets("abcdx") == "abcdx"
    finally:
        unregister_runtime_secrets({
            "vault_secret": "abcd",
            "bool_secret": "true",
        })


def test_finalize_report_draft_redacts_short_secret(monkeypatch):
    monkeypatch.setenv("LASR_TEST_FINAL_API_KEY", "hunter2")
    result = finalize_report_draft({"note": "token hunter2; not hunter2x"})
    assert result.content["note"] == "token [REDACTED]; not hunter2x"


def test_generic_short_env_names_do_not_match_working_directory(monkeypatch):
    from lasr.secret_hygiene import _SECRET_ENV

    assert _SECRET_ENV.search("PWD") is None
    assert _SECRET_ENV.search("OLDPWD") is None
    assert _SECRET_ENV.search("PASS") is None
    assert _SECRET_ENV.search("MYSQL_PWD") is not None
    assert _SECRET_ENV.search("DB_PASS") is not None
    monkeypatch.setenv("PWD", "/home/someone/project")
    monkeypatch.delenv("LASR_TEST_SHORT_API_KEY", raising=False)
    assert "PWD" not in secret_values()
    assert redact_secrets("/home/someone/project/x") == (
        "/home/someone/project/x")
