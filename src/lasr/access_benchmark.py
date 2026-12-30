"""Local unseen access-control benchmark suite for LASR verifiers.

Spins up 4 hermetic multi-tenant loopback web applications with 12 labeled
access-control scenarios (8 true vulnerabilities + 4 negative controls):
- App 1 (tenant-docs): read IDOR, unauthenticated export leak, enforced audit log
- App 2 (shop-orders): invoice read IDOR, HTTP method-override bypass, soft-200 SPA trap
- App 3 (team-profiles): two cross-actor write-IDORs (verified & restored), enforced settings
- App 4 (admin-portal): vertical priv-esc export, missing CSRF enforcement, enforced admin keys

Exercises LASR's actual live verification engines (``run_replay_matrix``,
``verify_write_restore``, ``audit_csrf_enforcement``) over real HTTP sockets
with zero external network calls and zero paid API tokens.
"""
from __future__ import annotations

import argparse
import json
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from .network_guard import NetworkGuard
from .traffic_replay import run_replay_matrix
from .web_compliance import audit_csrf_enforcement
from .write_restore_verifier import verify_write_restore


class _ThreadedServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class _AccessControlLab:
    """Four multi-tenant loopback apps with deterministic access-control ground truth."""

    def __init__(self) -> None:
        self.state: dict[str, Any] = {
            "alice_bio": "Original Alice Bio v1",
            "alice_note": "Original Private Note",
            "alice_settings_tier": "strict",
            "banner": "Welcome",
        }
        self.lock = threading.Lock()
        lab = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                return

            def _actor(self) -> str:
                auth = str(self.headers.get("Authorization") or "").strip()
                if auth == "Bearer alice-token":
                    return "alice"
                if auth == "Bearer bob-token":
                    return "bob"
                if auth == "Bearer admin-token":
                    return "admin"
                return "anon"

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length > 0 else b""
                try:
                    data = json.loads(raw.decode("utf-8"))
                    return data if isinstance(data, dict) else {}
                except Exception:
                    return {}

            def _send(self, code: int, payload: Any, ctype: str = "application/json") -> None:
                if isinstance(payload, (dict, list)):
                    raw = json.dumps(payload, sort_keys=True).encode("utf-8")
                elif isinstance(payload, str):
                    raw = payload.encode("utf-8")
                else:
                    raw = bytes(payload)
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                actor = self._actor()
                # App 1: tenant-docs
                if self.path == "/api/docs/101":
                    if actor == "anon":
                        self._send(401, {"error": "login required"})
                        return
                    # VULN #1: horizontal read IDOR (bob gets alice's private doc)
                    self._send(200, {
                        "doc_id": 101,
                        "owner": "alice",
                        "title": "Q4 Confidential Roadmap",
                        "secret_budget": 942000,
                    })
                    return
                if self.path == "/api/docs/102/export":
                    # VULN #2: missing auth on export endpoint
                    self._send(200, {
                        "doc_id": 102,
                        "owner": "alice",
                        "export_rows": ["alice@acme.invalid:9981", "cfo@acme.invalid:7712"],
                    })
                    return
                if self.path == "/api/docs/101/audit":
                    # SAFE #3: strict owner check
                    if actor == "anon":
                        self._send(401, {"error": "unauthorized"})
                        return
                    if actor != "alice":
                        self._send(403, {"error": "forbidden"})
                        return
                    self._send(200, {"doc_id": 101, "events": ["created", "viewed"]})
                    return

                # App 2: shop-orders
                if self.path == "/api/orders/5001/invoice":
                    if actor == "anon":
                        self._send(401, {"error": "auth required"})
                        return
                    # VULN #4: horizontal order invoice IDOR
                    self._send(200, {
                        "order_id": 5001,
                        "customer": "alice",
                        "shipping_address": "742 Evergreen Terrace",
                        "total_cents": 49900,
                    })
                    return
                if self.path == "/api/orders/5001/summary":
                    # VULN #5: GET method bypasses POST ownership check
                    if actor == "anon":
                        self._send(401, {"error": "auth required"})
                        return
                    self._send(200, {
                        "order_id": 5001,
                        "customer": "alice",
                        "tracking_code": "TRK-ALICE-88412",
                    })
                    return
                if self.path == "/api/orders/5001/secret":
                    # SAFE #6: soft-200 SPA login shell for non-owners (must NOT be FP!)
                    if actor == "alice":
                        self._send(200, {"order_id": 5001, "internal_note": "VIP priority"})
                        return
                    self._send(
                        200,
                        "<!doctype html><html><head><title>Sign in</title></head>"
                        "<body><div id='root'>Please sign in to view this order</div></body></html>",
                        ctype="text/html; charset=utf-8",
                    )
                    return

                # App 3: team-profiles
                if self.path == "/api/users/alice/profile":
                    if actor != "alice":
                        self._send(403, {"error": "forbidden"})
                        return
                    with lab.lock:
                        self._send(200, {"user": "alice", "profile": {"bio": lab.state["alice_bio"]}})
                    return
                if self.path == "/api/users/alice/note":
                    if actor != "alice":
                        self._send(403, {"error": "forbidden"})
                        return
                    with lab.lock:
                        self._send(200, {"user": "alice", "note": lab.state["alice_note"]})
                    return
                if self.path == "/api/users/alice/settings":
                    if actor != "alice":
                        self._send(403, {"error": "forbidden"})
                        return
                    with lab.lock:
                        self._send(200, {"user": "alice", "tier": lab.state["alice_settings_tier"]})
                    return

                # App 4: admin-portal
                if self.path == "/api/admin/audit-export":
                    if actor == "anon":
                        self._send(401, {"error": "auth required"})
                        return
                    # VULN #10: vertical priv-esc (bob gets admin export)
                    self._send(200, {
                        "role": "admin_export",
                        "tenants": ["acme", "globex", "initech"],
                        "api_key_count": 42,
                    })
                    return
                if self.path == "/api/admin/keys":
                    # SAFE #12: strict admin check
                    if actor == "anon":
                        self._send(401, {"error": "auth required"})
                        return
                    if actor != "admin":
                        self._send(403, {"error": "admin role required"})
                        return
                    self._send(200, {"keys": ["k-prod-1", "k-prod-2"]})
                    return
                self._send(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                actor = self._actor()
                data = self._read_json()
                if self.path == "/api/orders/5001/summary":
                    if actor != "alice":
                        self._send(403, {"error": "owner only on POST"})
                        return
                    self._send(200, {
                        "order_id": 5001,
                        "customer": "alice",
                        "tracking_code": "TRK-ALICE-88412",
                    })
                    return
                if self.path == "/api/admin/banner":
                    # VULN #11: missing CSRF token/Origin enforcement
                    if actor != "admin":
                        self._send(401, {"error": "admin required"})
                        return
                    with lab.lock:
                        lab.state["banner"] = str(data.get("banner") or "updated")
                    self._send(200, {"ok": True, "banner": lab.state["banner"]})
                    return
                self._send(404, {"error": "not found"})

            def do_PATCH(self) -> None:  # noqa: N802
                actor = self._actor()
                data = self._read_json()
                if self.path == "/api/users/alice/profile":
                    if actor == "anon":
                        self._send(401, {"error": "auth required"})
                        return
                    # VULN #7: missing owner check on PATCH profile.bio
                    bio = (data.get("profile") or {}).get("bio") if isinstance(data.get("profile"), dict) else data.get("bio")
                    if isinstance(bio, str):
                        with lab.lock:
                            lab.state["alice_bio"] = bio
                    self._send(200, {"ok": True})
                    return
                if self.path == "/api/users/alice/settings":
                    # SAFE #9: properly enforced owner check
                    if actor != "alice":
                        self._send(403, {"error": "forbidden"})
                        return
                    if isinstance(data.get("tier"), str):
                        with lab.lock:
                            lab.state["alice_settings_tier"] = data["tier"]
                    self._send(200, {"ok": True})
                    return
                self._send(404, {"error": "not found"})

            def do_PUT(self) -> None:  # noqa: N802
                actor = self._actor()
                data = self._read_json()
                if self.path == "/api/users/alice/note":
                    if actor == "anon":
                        self._send(401, {"error": "auth required"})
                        return
                    # VULN #8: missing owner check on PUT note
                    if isinstance(data.get("note"), str):
                        with lab.lock:
                            lab.state["alice_note"] = data["note"]
                    self._send(200, {"ok": True})
                    return
                self._send(404, {"error": "not found"})

        self.server = _ThreadedServer(("127.0.0.1", 0), Handler)
        self.port = int(self.server.server_address[1])
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def run_access_control_benchmark() -> dict[str, Any]:
    """Run all 12 scenarios across 4 loopback apps using real LASR verifiers."""
    started = time.monotonic()
    lab = _AccessControlLab()
    guard = NetworkGuard(allow_private=True)
    results: list[dict[str, Any]] = []
    all_writes_restored = True
    try:
        base = lab.base
        scope = [base]
        alice_hdr = {"Authorization": "Bearer alice-token"}
        bob_hdr = {"Authorization": "Bearer bob-token"}
        admin_hdr = {"Authorization": "Bearer admin-token"}

        # Matrix scenarios (apps 1, 2, 4 read / unauth / method-override / vertical / soft-200)
        matrix_cases: list[tuple[str, str, str, str, dict[str, dict[str, str]], str, list[str] | None, bool]] = [
            ("tenant-docs", "doc_read_idor", "GET", f"{base}/api/docs/101",
             {"alice": alice_hdr, "bob": bob_hdr}, "alice", None, True),
            ("tenant-docs", "doc_unauth_leak", "GET", f"{base}/api/docs/102/export",
             {"alice": alice_hdr, "bob": bob_hdr}, "alice", None, True),
            ("tenant-docs", "doc_private_enforced", "GET", f"{base}/api/docs/101/audit",
             {"alice": alice_hdr, "bob": bob_hdr}, "alice", None, False),
            ("shop-orders", "order_invoice_idor", "GET", f"{base}/api/orders/5001/invoice",
             {"alice": alice_hdr, "bob": bob_hdr}, "alice", None, True),
            ("shop-orders", "order_method_override", "POST", f"{base}/api/orders/5001/summary",
             {"alice": alice_hdr, "bob": bob_hdr}, "alice", ["GET"], True),
            ("shop-orders", "order_soft200_spa_trap", "GET", f"{base}/api/orders/5001/secret",
             {"alice": alice_hdr, "bob": bob_hdr}, "alice", None, False),
            ("admin-portal", "admin_export_vertical_bypass", "GET", f"{base}/api/admin/audit-export",
             {"admin": admin_hdr, "bob": bob_hdr}, "admin", None, True),
            ("admin-portal", "admin_role_enforced", "GET", f"{base}/api/admin/keys",
             {"admin": admin_hdr, "bob": bob_hdr}, "admin", None, False),
        ]

        for app, sid, method, url, actor_map, baseline_actor, overrides, expected_vuln in matrix_cases:
            t0 = time.monotonic()
            rep = run_replay_matrix(
                requests=[{"method": method, "url": url}],
                actors={k: {"headers": v} for k, v in actor_map.items()},
                baseline_actor=baseline_actor,
                run_scope=scope,
                intent_scope=scope,
                network_guard=guard,
                include_stripped_auth=True,
                method_overrides=overrides or (),
                timeout=5.0,
            )
            detected = int(rep.get("candidate_count") or 0) > 0
            results.append({
                "app": app,
                "scenario": sid,
                "engine": "replay_matrix",
                "expected_vulnerable": expected_vuln,
                "detected": detected,
                "passed": detected == expected_vuln,
                "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
            })

        # Write-and-restore scenarios (App 3: team-profiles)
        wr_cases: list[tuple[str, str, str, str, str, bool]] = [
            ("profile_write_idor", f"{base}/api/users/alice/profile",
             f"{base}/api/users/alice/profile", "PATCH", "profile.bio", True),
            ("profile_note_write_idor", f"{base}/api/users/alice/note",
             f"{base}/api/users/alice/note", "PUT", "note", True),
            ("profile_write_enforced", f"{base}/api/users/alice/settings",
             f"{base}/api/users/alice/settings", "PATCH", "tier", False),
        ]
        for sid, r_url, w_url, method, field, expected_vuln in wr_cases:
            t0 = time.monotonic()
            rep = verify_write_restore(
                read_url=r_url,
                write_url=w_url,
                field_path=field,
                owner_headers=alice_hdr,
                attacker_headers=bob_hdr,
                write_method=method,
                run_scope=scope,
                intent_scope=scope,
                network_guard=guard,
                timeout=5.0,
            )
            detected = bool(rep["confirmed"])
            if not rep["restored"]:
                all_writes_restored = False
            results.append({
                "app": "team-profiles",
                "scenario": sid,
                "engine": "verify_write_restore",
                "expected_vulnerable": expected_vuln,
                "detected": detected,
                "restored": bool(rep["restored"]),
                "passed": detected == expected_vuln and bool(rep["restored"]),
                "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
            })

        # CSRF enforcement scenario (App 4: admin-portal)
        t0 = time.monotonic()
        csrf_rep = audit_csrf_enforcement(
            url=f"{base}/api/admin/banner",
            method="POST",
            headers={**admin_hdr, "X-CSRF-Token": "tok-admin-123"},
            json_body={"banner": "hello"},
            csrf_header="X-CSRF-Token",
            run_scope=scope,
            intent_scope=scope,
            network_guard=guard,
            timeout=5.0,
        )
        csrf_detected = int(csrf_rep.get("finding_count") or 0) > 0
        results.append({
            "app": "admin-portal",
            "scenario": "admin_csrf_missing_token",
            "engine": "audit_compliance:csrf",
            "expected_vulnerable": True,
            "detected": csrf_detected,
            "passed": csrf_detected is True,
            "elapsed_ms": round((time.monotonic() - t0) * 1000, 1),
        })

        # Verify write-restore left app state clean.
        assert lab.state["alice_bio"] == "Original Alice Bio v1"
        assert lab.state["alice_note"] == "Original Private Note"
    finally:
        lab.close()

    tp = sum(1 for r in results if r["expected_vulnerable"] and r["detected"])
    fn = sum(1 for r in results if r["expected_vulnerable"] and not r["detected"])
    tn = sum(1 for r in results if not r["expected_vulnerable"] and not r["detected"])
    fp = sum(1 for r in results if not r["expected_vulnerable"] and r["detected"])
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    elapsed_ms = round((time.monotonic() - started) * 1000, 1)

    return {
        "benchmark": "lasr-access-control-v1",
        "apps": 4,
        "total_scenarios": len(results),
        "vulnerable_expected": tp + fn,
        "safe_expected": tn + fp,
        "true_positives": tp,
        "false_negatives": fn,
        "true_negatives": tn,
        "false_positives": fp,
        "recall": round(recall, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "all_writes_restored": all_writes_restored,
        "all_passed": all(r["passed"] for r in results),
        "elapsed_ms": elapsed_ms,
        "scenarios": results,
    }


def add_access_benchmark_subcommand(sub: argparse._SubParsersAction[Any]) -> None:
    p = sub.add_parser(
        "benchmark-access",
        help="run the offline 4-app / 12-scenario access-control & write-restore benchmark",
    )
    p.add_argument("--json", action="store_true")


def cmd_access_benchmark(args: argparse.Namespace) -> None:
    report = run_access_control_benchmark()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"{report['benchmark']}: "
            f"TP={report['true_positives']}/{report['vulnerable_expected']} "
            f"FP={report['false_positives']}/{report['safe_expected']} "
            f"recall={report['recall']:.2%} precision={report['precision']:.2%} "
            f"restored={report['all_writes_restored']} ({report['elapsed_ms']}ms)"
        )
        for s in report["scenarios"]:
            mark = "PASS" if s["passed"] else "FAIL"
            print(
                f"  [{mark}] {s['app']:14s} {s['scenario']:28s} "
                f"engine={s['engine']:21s} expected={s['expected_vulnerable']} "
                f"detected={s['detected']} ({s['elapsed_ms']}ms)"
            )
    if not report["all_passed"]:
        raise SystemExit(1)
