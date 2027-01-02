from __future__ import annotations

import urllib.parse
from unittest.mock import patch

import pytest

from lasr.exploit_verifier import ExploitVerifyError, verify_sqli


def _body_for(url: str) -> str:
    value = next(iter(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).values()), [""])[0]
    if "OR 1=2" in value:
        return "Your results are:\n"
    if value == "1" or value == "no-match":
        return "Your results are:\n"
    if "OR" in value:
        return "Your results are:\nUser01\nUser02\nUser03\nfoo\n"
    return "Your results are:\n"


def test_explicit_error_card_uses_verifier_error_oracle():
    calls = []

    def response(**kwargs):
        calls.append(kwargs)
        return {
            "status": 200, "headers": {}, "response_headers": {},
            "body": "SQLSTATE[42000]: syntax error at or near SELECT",
            "elapsed_ms": 12, "body_byte_length": 52,
        }

    entry = {
        "id": "native.error.single-quote",
        "technique": "error",
        "payload": "'",
        "source": "native.payload.card",
    }
    with patch("lasr.exploit_verifier.perform_observation", side_effect=response):
        result = verify_sqli(
            url="https://localhost:8443/benchmark/sqli-00/BenchmarkTest00026",
            parameter="BenchmarkTest00026",
            run_scope=["https://localhost:8443"],
            payload_package=[entry],
            lab_tls_ca_file="/lab-trust/ca.pem",
        )
    assert len(calls) == 2  # Baseline + explicit card.
    assert calls[0]["url"].endswith("BenchmarkTest00026=%27") is False
    assert calls[1]["url"].endswith("BenchmarkTest00026=%27")
    assert calls[1]["lab_tls_ca_file"] == "/lab-trust/ca.pem"
    finding = result["findings"][0]
    assert finding["confirmed"] is True
    assert finding["check"] == "sqli_error_based"
    assert result["confirmed"] is True
    assert result["probes"][-1]["probe"] == entry["id"]
    assert result["signals"] == ["error_based"]


def test_explicit_boolean_pair_preserves_ids_and_request_controls():
    def response(**kwargs):
        return {
            "status": 200, "headers": {}, "response_headers": {},
            "body": _body_for(kwargs["url"]),
            "elapsed_ms": 20, "body_byte_length": 120,
        }

    package = [
        {"id": "pair.bool.true", "technique": "boolean",
         "pair": "pair.bool", "payload": "' OR '1'='1"},
        {"id": "pair.bool.false", "technique": "boolean",
         "pair": "pair.bool", "payload": "' AND '1'='2"},
    ]
    with patch("lasr.exploit_verifier.perform_observation", side_effect=response):
        result = verify_sqli(
            url="https://localhost:8443/benchmark/sqli-00/BenchmarkTest00026",
            parameter="BenchmarkTest00026",
            run_scope=["https://localhost:8443"],
            payload_package=package,
            baseline_value="no-match",
        )
    # Existing gate requires a stronger semantic match than this varied
    # true/false response pair. Test actual request/ID delivery, not a forged TP.
    assert "boolean_diff" not in result["signals"]
    assert result["confirmed"] is False
    assert [p["probe"] for p in result["probes"]] == [
        "pair.bool.true", "pair.bool.false",
    ]


def test_bad_explicit_packages_are_rejected():
    required = dict(
        url="https://localhost:8443/benchmark/sqli-00/BenchmarkTest00026",
        parameter="BenchmarkTest00026", run_scope=["https://localhost:8443"],
    )
    with pytest.raises(ExploitVerifyError, match="sequence of mappings"):
        verify_sqli(payload_package="' OR 1=1", **required)
    with pytest.raises(ExploitVerifyError, match="require id and payload"):
        verify_sqli(payload_package=[{"id": "x", "technique": "error"}], **required)
    with pytest.raises(ExploitVerifyError, match="unsupported payload technique"):
        verify_sqli(payload_package=[{"id": "x", "technique": "bypass"}], **required)
