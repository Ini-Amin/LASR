"""Transparent egress ruleset planner and verifier (clean-room).

Based on the Pojun transparent egress concept (AGPL-3.0), independently
implemented in Python. Generates a reviewable nftables ruleset plus DNS
allowlist from explicit IP addresses; never resolves DNS, never executes
anything unless ``apply_transparent_egress`` is called explicitly as root
with ``--apply``. No upstream code copied.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
from typing import Any, Iterable

from .egress_proxy import EgressAllowlist

TABLE_NAME = "lasr_egress"
_UID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def _valid_ip(raw: str) -> str | None:
    try:
        address = ipaddress.ip_address(str(raw).strip())
    except ValueError:
        return None
    return str(address)


def plan_transparent_egress(allow_ips: Iterable[str], proxy_port: int,
                            *, uid: str = "lasr",
                            dns_servers: Iterable[str] = (),
                            allow_hosts: Iterable[str] = ()) -> dict[str, Any]:
    """Build a deterministic, offline nftables transparent-egress plan.

    ``allow_ips`` are concrete pinned IPs (global, non-private unless
    ``allow_hosts`` documents the intended lab targets). ``allow_hosts`` is
    recorded for audit only and never used to open rules on its own.
    """
    port = int(proxy_port)
    if not 1 <= port <= 65535:
        raise ValueError("proxy_port must be between 1 and 65535")
    ips = sorted({ip for ip in (_valid_ip(item) for item in allow_ips or ())
                  if ip is not None})
    if not ips:
        raise ValueError("at least one concrete allow IP is required")
    owner_uid = str(uid or "lasr").strip()
    if not _UID_RE.fullmatch(owner_uid):
        raise ValueError(
            "owner uid must match [A-Za-z0-9_.-]{1,64} (no quotes or newlines)")
    dns = sorted({ip for ip in (_valid_ip(item) for item in dns_servers or ())
                  if ip is not None})
    documented_hosts = EgressAllowlist(allow_hosts).to_dict()
    plan_body = {
        "schema_version": 1,
        "table": TABLE_NAME,
        "proxy_port": port,
        "owner_uid": owner_uid,
        "allow_ips": ips,
        "documented_hosts": documented_hosts,
        "dns_servers": dns,
    }
    checksum = hashlib.sha256(
        json.dumps(plan_body, sort_keys=True,
                   separators=(",", ":")).encode("utf-8")).hexdigest()
    lines = [
        f"# LASR transparent egress plan {checksum[:16]}",
        "# Review before applying. Requires root and nftables.",
        f"table inet {TABLE_NAME} {{",
        "  chain output {",
        "    type filter hook output priority 0; policy drop;",
        "    ct state established,related accept",
        "    oifname \"lo\" accept",
        f"    meta skuid \"{owner_uid}\" accept",
    ]
    for server in dns:
        family = "ip6" if ":" in server else "ip"
        lines.append(f"    {family} daddr {server} udp dport 53 accept")
        lines.append(f"    {family} daddr {server} tcp dport 53 accept")
    for ip in ips:
        family = "ip6" if ":" in ip else "ip"
        lines.append(f"    {family} daddr {ip} tcp dport {{80, 443}} accept")
    lines.extend([
        "  }",
        "  chain nat_output {",
        "    type nat hook output priority -100; policy accept;",
        "    oifname \"lo\" return",
        f"    meta skuid \"{owner_uid}\" return",
    ])
    for ip in ips:
        family = "ip6" if ":" in ip else "ip"
        lines.append(f"    {family} daddr {ip} tcp dport {{80, 443}} return")
    lines.extend([
        "    tcp dport {80, 443} redirect to :" + str(port),
        "  }",
        "}",
    ])
    return {
        **plan_body,
        "checksum": checksum,
        "nftables": "\n".join(lines) + "\n",
        "requires_root": True,
    }


def verify_transparent_egress(*, table: str = TABLE_NAME,
                              nft_binary: str | None = None) -> dict[str, Any]:
    """Read-only check of whether the nftables table is installed."""
    binary = nft_binary or shutil.which("nft")
    if not binary:
        return {"installed": False, "reason": "nft_unavailable"}
    try:
        proc = subprocess.run([binary, "list", "table", "inet", table],
                              capture_output=True, text=True, timeout=10,
                              check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"installed": False, "reason": type(exc).__name__}
    return {"installed": proc.returncode == 0,
            "reason": "present" if proc.returncode == 0 else "table_absent"}


def apply_transparent_egress(plan: dict[str, Any], *, apply: bool = False,
                             rollback: bool = False,
                             nft_binary: str | None = None) -> dict[str, Any]:
    """Apply or roll back a plan; refuses without explicit root authorization."""
    if not apply and not rollback:
        return {"applied": False, "reason": "dry_run_only"}
    if os.geteuid() != 0:
        return {"applied": False, "reason": "root_required"}
    binary = nft_binary or shutil.which("nft")
    if not binary:
        return {"applied": False, "reason": "nft_unavailable"}
    table = str(plan.get("table") or TABLE_NAME)
    if table != TABLE_NAME:
        return {"applied": False, "reason": "unexpected_table"}
    payload = (f"delete table inet {table}\n" if rollback
               else str(plan.get("nftables") or ""))
    try:
        proc = subprocess.run([binary, "-f", "-"], input=payload,
                              capture_output=True, text=True, timeout=20,
                              check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"applied": False, "reason": type(exc).__name__}
    return {"applied": proc.returncode == 0,
            "reason": "ok" if proc.returncode == 0
            else (proc.stderr or "nft_failed")[:300]}
