"""Unified EventStore SiteMap / Endpoint Inventory projection for a harness run.

Pure Python standard library offline aggregator merging discovered and observed
endpoints across all LASR run artifacts:
- ``observe_http`` (``harness_http_observation``)
- ``observe_browser`` (``browser.fetch``, ``browser.network``, ``hunt.browser_navigation``)
- ``analyze_js`` (``harness_js_audit`` API endpoints & Next.js Server Actions)
- ``audit_schema`` (``harness_schema_audit`` OpenAPI/Swagger operations)
- Worker-reported ``coverage_delta`` (``harness.intent_heartbeat`` / ``harness.intent_result``)

Gives downstream workers (authz, business_logic, browser) an instant deduplicated
catalog of every discovered endpoint, its last observed status, parameter names,
actor identities seen, and whether authorization testing has covered it.
"""
from __future__ import annotations

import json
import urllib.parse
from typing import Any

from .secret_hygiene import redact_value
from .store import EventStore
from .ttda_quarantine import evaluate_run_quarantine, is_host_quarantined

_LIVE_SOURCES = frozenset({
    "observe_http", "browser_fetch", "browser_network", "imported_traffic",
})


def _parse_url_parts(raw_url: str, default_host: str = "") -> tuple[str, str, list[str]]:
    text = str(raw_url or "").strip()
    if not text:
        return "", "/", []
    if text.startswith("/"):
        parsed = urllib.parse.urlsplit(text)
        host = default_host.lower().strip()
        path = parsed.path or "/"
        params = sorted({k for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True) if k})
        return host, path, params
    parsed = urllib.parse.urlsplit(text)
    host = (parsed.netloc or parsed.hostname or default_host).lower().strip()
    path = parsed.path or "/"
    params = sorted({k for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True) if k})
    return host, path, params


def _load_json_blob(store: EventStore, sha256: str) -> dict[str, Any] | None:
    if not sha256:
        return None
    raw = store.get_evidence(sha256)
    if not raw:
        return None
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _host_in_run_scope(ep_host: str, run_scope: list[str]) -> bool:
    """Return True if ``ep_host`` belongs to the run's frozen host scope."""
    if not run_scope:
        return True
    h_raw = str(ep_host or "").strip().lower().rstrip(".")
    if not h_raw:
        return False
    if h_raw.startswith("ble:"):
        from .ble_observer import ble_device_in_scope
        return ble_device_in_scope(h_raw[4:], run_scope)
    h_bare = h_raw.split(":", 1)[0] if ":" in h_raw and not h_raw.startswith("[") else h_raw
    for entry in run_scope:
        e = str(entry or "").strip().lower()
        if not e:
            continue
        if "://" in e:
            p = urllib.parse.urlsplit(e)
            e_netloc = (p.netloc or "").lower().rstrip(".")
            e_host = (p.hostname or "").lower().rstrip(".")
            if h_raw == e_netloc or h_bare == e_host:
                return True
            if e_host.startswith("*."):
                sfx = e_host[1:]
                if h_bare.endswith(sfx) and len(h_bare) > len(sfx):
                    return True
        else:
            e_host = e.split("/", 1)[0].rstrip(".")
            e_bare = e_host.split(":", 1)[0] if ":" in e_host and not e_host.startswith("[") else e_host
            if e_bare.startswith("*."):
                sfx = e_bare[1:]
                if h_bare.endswith(sfx) and len(h_bare) > len(sfx):
                    return True
            elif h_raw == e_host or h_bare == e_bare:
                return True
    return False


def build_run_sitemap(
    store: EventStore,
    run_id: str,
    *,
    host: str = "",
    method: str = "",
    untested_only: bool = False,
    include_third_party: bool = False,
    limit: int = 500,
) -> dict[str, Any]:
    """Aggregate a deduplicated endpoint catalog for ``run_id`` from EventStore.

    By default keeps ``endpoints`` restricted to in-scope run hosts and places
    third-party browser/CDN/analytics dependencies under ``third_party_dependencies``.
    """
    events = store.list_events(limit=1_000_000)
    run_target = ""
    run_scope: list[str] = []
    for ev in events:
        p = ev.payload or {}
        if ev.event_type == "harness.run_created" and p.get("run_id") == run_id:
            run_target = str(p.get("target") or "")
            raw_sc = p.get("scope")
            if isinstance(raw_sc, list):
                run_scope = [str(x) for x in raw_sc if str(x).strip()]
            break
    default_host = ""
    if run_target:
        tparts = urllib.parse.urlsplit(
            run_target if "://" in run_target else f"https://{run_target}"
        )
        default_host = (tparts.netloc or tparts.hostname or "").lower()

    entries: dict[tuple[str, str, str], dict[str, Any]] = {}
    by_source_counts: dict[str, int] = {}

    def _record(
        *,
        ep_host: str,
        ep_method: str,
        ep_path: str,
        source: str,
        status: int | None = None,
        params: list[str] | None = None,
        identity: str | None = None,
        test_class: str | None = None,
        intent_id: str | None = None,
        requires_auth: bool | None = None,
    ) -> None:
        h = str(ep_host or "").strip().lower().rstrip(".")
        if not h:
            return
        m = str(ep_method or "GET").strip().upper()
        p = "/" + str(ep_path or "/").lstrip("/")
        if len(p) > 1:
            p = p.rstrip("/")
        key = (h, m, p)
        rec = entries.get(key)
        if rec is None:
            rec = {
                "host": h,
                "method": m,
                "path": p,
                "sources": set(),
                "statuses_seen": set(),
                "last_status": None,
                "query_params": set(),
                "identities_seen": set(),
                "test_classes": set(),
                "intents": set(),
                "requires_auth": None,
            }
            entries[key] = rec
        if source not in rec["sources"]:
            by_source_counts[source] = by_source_counts.get(source, 0) + 1
        rec["sources"].add(source)
        if isinstance(status, int) and status > 0:
            rec["statuses_seen"].add(status)
            rec["last_status"] = status
        for qp in params or ():
            if qp:
                rec["query_params"].add(str(redact_value(qp))[:64])
        if identity and str(identity).strip():
            rec["identities_seen"].add(str(identity).strip()[:64])
        if test_class and str(test_class).strip():
            rec["test_classes"].add(str(test_class).strip())
        if intent_id and str(intent_id).strip():
            rec["intents"].add(str(intent_id).strip())
        if requires_auth is not None and rec["requires_auth"] is None:
            rec["requires_auth"] = bool(requires_auth)

    for ev in events:
        p = ev.payload or {}
        if p.get("run_id") != run_id:
            continue
        etype = ev.event_type
        iid = str(p.get("intent_id") or "")

        if etype == "harness.evidence_recorded":
            tool = str(p.get("tool") or "")
            raw_url = str(p.get("url") or "")
            if tool == "harness_http_observation" and raw_url:
                eh, ep, qps = _parse_url_parts(raw_url, default_host)
                _record(
                    ep_host=eh,
                    ep_method=str(p.get("method") or "GET"),
                    ep_path=ep,
                    source="observe_http",
                    status=p.get("http_status"),
                    params=qps,
                    identity=p.get("identity_label"),
                    intent_id=iid,
                )
            elif tool in ("harness_js_analysis", "harness_js_audit"):
                blob = _load_json_blob(store, str(p.get("sha256") or ""))
                inv = (blob or {}).get("inventory") if isinstance(blob, dict) else None
                if isinstance(inv, dict):
                    src_host, _, _ = _parse_url_parts(
                        str((blob or {}).get("url") or raw_url), default_host
                    )
                    js_eps = inv.get("api_paths") or inv.get("api_endpoints") or ()
                    for raw_ep in js_eps:
                        eh, ep, qps = _parse_url_parts(str(raw_ep), src_host or default_host)
                        _record(
                            ep_host=eh, ep_method="GET", ep_path=ep,
                            source="js_bundle", params=qps, intent_id=iid,
                        )
            elif tool == "harness_schema_audit":
                blob = _load_json_blob(store, str(p.get("sha256") or ""))
                if isinstance(blob, dict):
                    spec_base = str(blob.get("base_url") or raw_url or "")
                    b_host, _, _ = _parse_url_parts(spec_base, default_host)
                    for op in blob.get("operations") or ():
                        if not isinstance(op, dict):
                            continue
                        op_url = str(op.get("url") or op.get("path") or "")
                        eh, ep, qps = _parse_url_parts(op_url, b_host or default_host)
                        _record(
                            ep_host=eh,
                            ep_method=str(op.get("method") or "GET"),
                            ep_path=ep,
                            source="openapi_schema",
                            params=qps,
                            intent_id=iid,
                            requires_auth=op.get("requires_auth"),
                        )
            elif tool == "harness_browser_observation" and raw_url:
                eh, ep, qps = _parse_url_parts(raw_url, default_host)
                b_action = str(p.get("browser_action") or "")
                _record(
                    ep_host=eh,
                    ep_method=str(p.get("method") or "GET"),
                    ep_path=ep,
                    source="browser_fetch" if b_action == "fetch" else "browser_network",
                    status=p.get("http_status"),
                    params=qps,
                    intent_id=iid,
                )
            elif tool == "harness_ble_observation":
                ble_dev = str(p.get("device_address") or "ble").lower()
                ble_act = str(p.get("ble_action") or "BLE").upper()
                ble_svc = str(p.get("service_uuid") or "")
                ble_chr = str(p.get("char_uuid") or "")
                ble_path = "/" + "/".join(x for x in (ble_svc, ble_chr) if x)
                _record(
                    ep_host=f"ble:{ble_dev}",
                    ep_method=ble_act,
                    ep_path=ble_path or "/",
                    source="observe_ble",
                    intent_id=iid,
                )

        elif etype == "browser.fetch":
            eh, ep, qps = _parse_url_parts(str(p.get("url") or ""), default_host)
            _record(
                ep_host=eh,
                ep_method=str(p.get("method") or "GET"),
                ep_path=ep,
                source="browser_fetch",
                status=p.get("status"),
                params=qps,
                intent_id=iid,
            )

        elif etype == "browser.network":
            for rec in p.get("records") or ():
                if not isinstance(rec, dict):
                    continue
                r_url = str(rec.get("url") or "")
                if not r_url:
                    continue
                eh, ep, qps = _parse_url_parts(r_url, default_host)
                r_meth = str(rec.get("method") or rec.get("request_method") or "GET")
                _record(
                    ep_host=eh,
                    ep_method=r_meth,
                    ep_path=ep,
                    source="browser_network",
                    status=rec.get("status"),
                    params=qps,
                    intent_id=iid,
                )

        elif etype == "hunt.browser_navigation":
            eh, ep, qps = _parse_url_parts(str(p.get("url") or ""), default_host)
            _record(
                ep_host=eh, ep_method="GET", ep_path=ep,
                source="browser_network", status=p.get("status"),
                params=qps, intent_id=iid,
            )

        elif etype == "harness.traffic_imported":
            for rec in p.get("endpoints") or ():
                if not isinstance(rec, dict):
                    continue
                r_url = str(rec.get("url") or "")
                if not r_url:
                    continue
                eh, ep, qps = _parse_url_parts(r_url, default_host)
                raw_status = rec.get("status")
                st_int = int(raw_status) if isinstance(raw_status, int) and raw_status > 0 else None
                _record(
                    ep_host=eh,
                    ep_method=str(rec.get("method") or "GET"),
                    ep_path=ep,
                    source="imported_traffic",
                    status=st_int,
                    params=qps,
                    identity=rec.get("identity_label"),
                    intent_id=iid,
                )

        elif etype in ("harness.intent_heartbeat", "harness.intent_result"):
            cov_list = (
                (p.get("result") or {}).get("coverage_delta")
                if etype == "harness.intent_result"
                else p.get("coverage_delta")
            )
            for cov in cov_list or ():
                if not isinstance(cov, dict):
                    continue
                _record(
                    ep_host=str(cov.get("host") or ""),
                    ep_method=str(cov.get("method") or "GET"),
                    ep_path=str(cov.get("path") or "/"),
                    source="coverage_delta",
                    test_class=cov.get("test_class"),
                    intent_id=iid,
                )

    host_filter = str(host or "").strip().lower().rstrip(".")
    method_filter = str(method or "").strip().upper()
    cap = max(1, min(int(limit), 2000))

    q_report = evaluate_run_quarantine(store, run_id)
    items: list[dict[str, Any]] = []
    third_party_items: list[dict[str, Any]] = []
    third_party_hosts: set[str] = set()
    hosts_seen: set[str] = set()
    observed_live_count = 0
    untested_count = 0
    authz_untested_count = 0

    for rec in entries.values():
        if host_filter and rec["host"] != host_filter:
            continue
        if method_filter and rec["method"] != method_filter:
            continue
        in_scope = _host_in_run_scope(rec["host"], run_scope) or bool(host_filter)
        sources = sorted(rec["sources"])
        identities = sorted(rec["identities_seen"])
        tclasses = sorted(rec["test_classes"])
        observed_live = bool(rec["sources"] & _LIVE_SOURCES)
        authz_tested = ("access_control" in rec["test_classes"]) or (len(identities) >= 2)
        q_flag, q_reasons = is_host_quarantined(q_report, rec["host"])
        item_dict = {
            "host": rec["host"],
            "method": rec["method"],
            "path": rec["path"],
            "sources": sources,
            "statuses_seen": sorted(rec["statuses_seen"]),
            "last_status": rec["last_status"],
            "query_params": sorted(rec["query_params"]),
            "identities_seen": identities,
            "test_classes": tclasses,
            "intents": sorted(rec["intents"]),
            "requires_auth": rec["requires_auth"],
            "observed_live": observed_live,
            "authz_tested": authz_tested,
            "in_scope": in_scope,
            "quarantined": q_flag,
            "quarantine_reasons": q_reasons,
        }
        if not in_scope and not include_third_party:
            third_party_hosts.add(rec["host"])
            third_party_items.append(item_dict)
            continue
        if observed_live:
            observed_live_count += 1
        else:
            untested_count += 1
        if not authz_tested:
            authz_untested_count += 1
        if untested_only and observed_live:
            continue
        hosts_seen.add(rec["host"])
        items.append(item_dict)

    # Prioritize non-quarantined, undiscovered-live, authz-untested endpoints first
    items.sort(key=lambda x: (
        x["quarantined"], x["observed_live"], x["authz_tested"],
        x["host"], x["path"], x["method"],
    ))
    third_party_items.sort(key=lambda x: (x["host"], x["path"], x["method"]))
    truncated = len(items) > cap
    return {
        "run_id": run_id,
        "total_endpoints": len(items),
        "returned_endpoints": min(len(items), cap),
        "truncated": truncated,
        "hosts": sorted(hosts_seen),
        "observed_live_count": observed_live_count,
        "untested_count": untested_count,
        "authz_untested_count": authz_untested_count,
        "third_party_dependencies": {
            "host_count": len(third_party_hosts),
            "endpoint_count": len(third_party_items),
            "hosts": sorted(third_party_hosts)[:100],
            "endpoints": third_party_items[:50],
            "truncated": len(third_party_items) > 50,
        },
        "quarantined_hosts": q_report["quarantined_hosts"],
        "quarantined_count": q_report["quarantined_count"],
        "by_source": dict(sorted(by_source_counts.items())),
        "endpoints": items[:cap],
    }
