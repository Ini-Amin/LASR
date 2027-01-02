from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from lasr.harness import HarnessAdapter, HarnessError
from lasr.harness_mcp import HarnessMCPServer
from lasr.store import EventStore
from lasr.tools import HuntScope, ToolExecutor
from fixtures.local_sql_app import RealSQLFixture

ROOT = Path(__file__).resolve().parents[1]
import scripts.evaluate_real_flow as evaluation


@pytest.fixture
def leased_adapter(tmp_path):
    adapter = HarnessAdapter(EventStore(tmp_path / "dispatch.db"))
    packet = HarnessAdapter._example_task_packet("dispatch-test")
    packet.update({"intent_id": "flow-verify", "idempotency_key": "intent-dispatch-test"})
    adapter.create_run(run_id="dispatch-test", target=packet["target"],
                       scope=packet["scope"])
    adapter.add_intent(packet)
    claim = adapter.claim(
        run_id="dispatch-test", intent_id="flow-verify",
        worker_id="verifier", idempotency_key="dispatch-lease",
    )
    yield adapter, claim
    adapter.close()


def test_missing_adapter_fails_without_fallback(tmp_path):
    tools = ToolExecutor(
        EventStore(tmp_path / "f.db"), "flow", tmp_path / "ws",
        HuntScope(("localhost",)), codemode_enabled=False,
    )
    outcome = tools.execute("exploit_verify", {
        "mode": "sqli", "url": "http://localhost/a", "parameter": "q",
    }, {"intent_id": "x", "role": "verifier", "claim_token": "anything"})
    assert outcome["error"] == "harness_adapter_unconfigured"
    tools.store.close()


def test_no_footprint_without_claim(leased_adapter):
    adapter, claim = leased_adapter
    tools = ToolExecutor(
        adapter.store, "dispatch-test", Path(tempfile.mkdtemp()),
        HuntScope.build(scope=["https://app.example.test"]),
        harness_adapter=adapter, codemode_enabled=False,
    )
    outcome = tools.execute("exploit_verify", {
        "mode": "sqli", "url": "https://app.example.test", "parameter": "q",
    }, {"intent_id": "flow-verify", "worker_id": "worker-missing", "role": "verifier"})
    assert outcome["error"] in {"claim_context_required", "claim_token_required"}
    assert outcome["missing"] == "claim_token"


def test_native_adapter_recovers_prototype_pollution_dispatch(leased_adapter):
    adapter, claim = leased_adapter
    with patch("lasr.exploit_verifier.perform_observation", return_value={
        "status": 200, "headers": {}, "response_headers": {},
        "body": "{}", "elapsed_ms": 1, "body_byte_length": 2,
    }) as called:
        result = adapter.exploit_verify(
            run_id="dispatch-test", intent_id="flow-verify",
            worker_id="verifier", claim_token=claim["claim_token"],
            mode="prototype_pollution", url="https://app.example.test",
            parameter="profile",
        )
    assert result["tool"] == "harness_exploit_prototype_pollution"
    assert called.called


def test_sqli_package_trust_is_not_silently_dropped(leased_adapter):
    adapter, claim = leased_adapter
    package = [{"id": "local.error", "technique": "error", "payload": "'"}]
    with patch("lasr.exploit_verifier.perform_observation", return_value={
        "status": 200, "headers": {}, "response_headers": {},
        "body": "{}", "elapsed_ms": 1, "body_byte_length": 2,
    }) as called:
        adapter.exploit_verify(
            run_id="dispatch-test", intent_id="flow-verify",
            worker_id="verifier", claim_token=claim["claim_token"],
            mode="sqli", url="https://app.example.test", parameter="q",
            payload_package=package, lab_tls_ca_file="/lab-ca.pem",
        )
    transport_kwargs = called.call_args.kwargs
    assert transport_kwargs["lab_tls_ca_file"] == "/lab-ca.pem"
    assert transport_kwargs["url"].endswith("q=%27")
    assert called.call_args.kwargs["lab_tls_ca_file"] == "/lab-ca.pem"
    with pytest.raises(HarnessError, match="supported only for sqli"):
        adapter.exploit_verify(
            run_id="dispatch-test", intent_id="flow-verify",
            worker_id="verifier", claim_token=claim["claim_token"],
            mode="nosqli", url="https://app.example.test",
            payload_package=package,
        )


def test_actual_recon_to_claimed_verification_and_true_parameterized_control(tmp_path):
    outcome = evaluation.evaluate(workspace=tmp_path / "actual")
    assert outcome["valid_measurement"] is True, outcome["unclassified"]
    assert outcome["java_source_used_for_parameter_selection"] is False
    assert outcome["recon"]["details"]["surface"]["bootstrapped"] is True
    assert {r["name"] for r in outcome["parameter_discovery"]} == {"password"}
    assert outcome["results"]["positive"]["tool_result"]["confirmed"] is True
    safe = outcome["results"]["strong_negative"]["tool_result"]
    assert safe["confirmed"] is False
    assert safe["finding_count"] == 0
    assert safe["confidence"] == "none"
    assert outcome["scope_denial"]["error"]
    assert outcome["claim_denial"]["missing"] == "claim_token"
    trace = outcome["parameter_control_trace"]
    assert [r["input"] for r in trace] == ["lab", "1", "'"]
    assert [r["row_count"] for r in trace] == [1, 0, 0]
    assert all(r["parameterized"] for r in trace)
    raw_safe = [t for t in outcome["transport_trace"]
                if "/parameterized-login" in str(t["request_url"])
                and "%27" in str(t["request_url"])]
    assert len(raw_safe) == 1
    assert raw_safe[0]["body"] == "Your results are:\n"
    save = tmp_path / "actual-out.json"
    save.write_text(json.dumps(outcome, indent=2))
    assert '"claim_token":' not in save.read_text()


@patch("scripts.evaluate_real_flow.urllib.request.urlopen", side_effect=OSError("injected failure"))
def test_fixture_health_failure_stops_before_probes(_mocked, tmp_path):
    with pytest.raises((OSError, RuntimeError)):
        evaluation.evaluate(workspace=tmp_path / "down")


def test_real_mcp_claim_dispatch_to_sql_verification(tmp_path):
    """Actual MCP calls use SQL behavior, not transport-body stand-ins."""
    with RealSQLFixture() as lab:
        adapter = HarnessAdapter(EventStore(tmp_path / "mcp.db"))
        packet = HarnessAdapter._example_task_packet("mcp-real")
        packet.update({
            "intent_id": "flow-verify", "idempotency_key": "mcp-real-intent",
            "target": lab.origin, "scope": [lab.origin],
            "budget": {"minutes": 5, "tool_calls": 20, "tokens": None},
        })
        try:
            adapter.create_run(run_id="mcp-real", target=lab.origin,
                               scope=[lab.origin])
            adapter.add_intent(packet)
            claim = adapter.claim(
                run_id="mcp-real", intent_id="flow-verify",
                worker_id="verifier", idempotency_key="mcp-real-lease",
            )
            server = HarnessMCPServer(adapter, coordinator_token="local-lab")
            outcomes = {}
            for call_id, label in ((1, "vulnerable-login"), (2, "parameterized-login")):
                response = server.handle({
                    "jsonrpc": "2.0", "id": call_id, "method": "tools/call",
                    "params": {"name": "exploit_verify", "arguments": {
                        "run_id": "mcp-real", "intent_id": "flow-verify",
                        "worker_id": "verifier", "claim_token": claim["claim_token"],
                        "mode": "sqli", "url": f"{lab.origin}/{label}",
                        "parameter": "password", "dbms": "sqlite",
                        "payload_package": [evaluation.PROBE],
                        "max_payloads": 16,
                    }},
                })
                assert response is not None
                assert response["result"]["isError"] is False, response
                outcomes[label] = response["result"]["structuredContent"]
            assert outcomes["vulnerable-login"]["confirmed"] is True
            safe = outcomes["parameterized-login"]
            assert safe["confirmed"] is False
            assert safe["finding_count"] == 0
            assert safe["confidence"] == "none"
        finally:
            adapter.close()
