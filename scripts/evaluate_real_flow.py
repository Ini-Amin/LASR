"""Real loopback recon/verification flow through HarnessAdapter's actual gates."""
from __future__ import annotations

import json
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO), str(REPO / "tests"), str(REPO / "src")]

from fixtures.local_sql_app import RealSQLFixture  # noqa: E402
from lasr.harness import HarnessAdapter, SCHEMA_VERSION  # noqa: E402
from lasr.hunt_flow import HuntStageTracker, run_recon_stage  # noqa: E402
from lasr.network_guard import NetworkGuard  # noqa: E402
from lasr.store import EventStore  # noqa: E402
from lasr.tools import HuntScope, ToolExecutor  # noqa: E402

PROBE = {"id": "lab-error-quote", "technique": "error", "payload": "'"}


def _query_candidates(endpoints: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Use only query parameters observed through the HTML recon response."""
    found: list[dict[str, str]] = []
    for endpoint in endpoints:
        path = str(endpoint.get("path") or "")
        observed = endpoint.get("parameters") or endpoint.get("params") or []
        entries = observed if isinstance(observed, list) else []
        for item in entries:
            if not isinstance(item, dict) or (item.get("in") or item.get("location")) != "query":
                continue
            name = str(item.get("name") or "")
            if name:
                found.append({"path": path, "name": name})
    return found


def evaluate(*, workspace: Path | None = None) -> dict[str, Any]:
    workspace = workspace or Path(tempfile.mkdtemp(prefix="lasr-real-flow-"))
    if workspace.exists() is False:
        workspace.mkdir(parents=True)
    report: dict[str, Any] = {
        "evaluation_kind": "scripted-native-flow-real-input-control",
        "autonomous_llm_discovery_claimed": False,
        "java_source_used_for_parameter_selection": False,
        "valid_measurement": False,
        "checks": [], "unclassified": [],
        "limitations": [
            "driver-selected SQLi objective, not autonomous search",
            "no full-suite precision or recall claim",
            "no standalone replay-stage evaluation",
        ],
    }
    with RealSQLFixture() as lab:
        origin = lab.origin
        scope = [origin]
        store = EventStore(workspace / "flow.db")
        adapter = HarnessAdapter(store)
        packet = HarnessAdapter._example_task_packet("local-flow")
        packet.update({
            "run_id": "local-flow", "intent_id": "sqli-login",
            "idempotency_key": "local-flow-intent", "target": origin,
            "scope": scope,
            "objective": "Check SQL handling on the local form parameters",
            "constraints": ["only the explicitly configured loopback local fixture"],
            "lease_seconds": 120,
            "budget": {"minutes": 5, "tool_calls": 64, "tokens": None},
        })
        try:
            adapter.create_run(
                run_id="local-flow", target=origin, scope=scope,
                idempotency_key="local-flow-run",
            )
            adapter.add_intent(packet)
            claim = adapter.claim(
                run_id="local-flow", intent_id="sqli-login",
                worker_id="verifier", idempotency_key="local-flow-lease",
            )
            tools = ToolExecutor(
                store=store, run_id="local-flow", workspace=workspace / "tools",
                scope=HuntScope.build(scope=scope), harness_adapter=adapter,
                network_guard=NetworkGuard(allow_private=True),
                codemode_enabled=False,
            )
            emitted: list[dict[str, Any]] = []
            tracker = HuntStageTracker(
                "local-flow", lambda event, value: emitted.append(
                    {"event": event, **value}))
            report["recon"] = run_recon_stage(
                tracker, tools=tools, target=lab.origin, scope=scope,
                identify=("X-Lab-Owner", "local-fixture"),
                auto_recon=True,
            )
            endpoints = (_surface := report["recon"]["details"]["surface"]).get(
                "endpoints", [])
            candidates = _query_candidates(endpoints)
            report["parameter_discovery"] = candidates
            if not candidates:
                report["unclassified"].append(
                    "native recon did not extract any form/query parameter")
                return report
            tool_context = {
                "role": "verifier", "worker_id": "verifier",
                "intent_id": "sqli-login", "claim_token": claim["claim_token"],
            }
            results: dict[str, Any] = {}
            from lasr import exploit_verifier as probe_verifier
            original_transport = probe_verifier.perform_observation
            transport_trace: list[dict[str, Any]] = []

            def capture_transport(**transport_args: Any) -> dict[str, Any]:
                result = original_transport(**transport_args)
                transport_trace.append({
                    "request_url": transport_args.get("url"),
                    "status": result.get("status"),
                    "final_url": result.get("final_url"),
                    "body": str(result.get("body") or "")[:1000],
                })
                return result

            probe_verifier.perform_observation = capture_transport
            try:
                for nominal, route in (
                    ("positive", "vulnerable-login"),
                    ("strong_negative", "parameterized-login"),
                ):
                    candidates_for_route = [c for c in candidates if route in c["path"]]
                    if len(candidates_for_route) != 1:
                        report["unclassified"].append(f"parameter selection for {route} failed")
                        continue
                    candidate = candidates_for_route[0]
                    tracker.start("hunt", {"source": "native_recon_parameters"})
                    results[nominal] = {
                        "discovered": candidate,
                        "tool_result": tools.execute("exploit_verify", {
                            "mode": "sqli",
                            "url": urllib.parse.urljoin(origin, candidate["path"]),
                            "parameter": candidate["name"], "payload_package": [PROBE],
                            "dbms": "sqlite", "max_payloads": 16,
                        }, tool_context),
                    }
                    tracker.complete("hunt", status="completed", details={
                        "route": route, "confirmed": bool(
                            results[nominal]["tool_result"].get("confirmed")),
                    })
            finally:
                probe_verifier.perform_observation = original_transport
            report["transport_trace"] = transport_trace
            report["results"] = results
            if results.get("positive", {}).get("tool_result", {}).get("confirmed") is True:
                report["checks"].append("native flow confirmed the labelled vulnerable endpoint")
            else:
                report["unclassified"].append("native positive verification failed or was blocked")
            safe = results.get("strong_negative", {}).get("tool_result", {})
            if safe and safe.get("confirmed") is False:
                report["checks"].append("no confirmation on live user-input parameterized endpoint")
            else:
                report["unclassified"].append("parameterized control failed or was not verified")
            actual_inputs = [t["input"] for t in lab.traces
                             if t["path"] == "/parameterized-login"]
            if "'" in actual_inputs:
                report["checks"].append("SQL-like input actually reached and left parameterized endpoint")
            else:
                report["unclassified"].append("SQL-like input did not reach the safe endpoint")
            report["parameter_control_trace"] = [
                t for t in lab.traces if t["path"] == "/parameterized-login"]
            denied = tools.execute("exploit_verify", {
                "mode": "sqli", "url": "https://example.invalid/no-access",
                "parameter": "irrelevant", "payload_package": [PROBE],
            }, tool_context)
            report["scope_denial"] = denied
            if denied.get("error") and not denied.get("confirmed"):
                report["checks"].append("out-of-scope verifier call rejected")
            else:
                report["unclassified"].append("out-of-scope probe was not rejected")
            no_claim = tools.execute("exploit_verify", {
                "mode": "sqli", "url": origin, "parameter": "irrelevant",
            }, {"role": "verifier", "intent_id": "sqli-login"})
            report["claim_denial"] = no_claim
            if no_claim.get("error") in {"claim_context_required", "claim_token_required"}:
                report["checks"].append("missing lease fails before probing")
            else:
                report["unclassified"].append("missing lease was not rejected explicitly")
            report["valid_measurement"] = not report["unclassified"]
            report["flow_events"] = emitted
            return report
        except Exception as exc:
            report["unclassified"].append(
                f"flow integration failure: {type(exc).__name__}: {str(exc)[:1000]}")
            return report
        finally:
            try:
                if tools.harness_adapter is not None:
                    tools.harness_adapter.close()
            except Exception:
                pass
            store.close()


if __name__ == "__main__":
    result = evaluate()
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/lasr-real-flow.json")
    target.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: result.get(k) for k in (
        "valid_measurement", "checks", "unclassified", "parameter_discovery",
        "parameter_control_trace", "scope_denial", "claim_denial")}))
    raise SystemExit(0 if result.get("valid_measurement") else 2)
