import json
import subprocess
import sys

from lasr.transparent_egress import (apply_transparent_egress,
                                     plan_transparent_egress,
                                     verify_transparent_egress)


def test_plan_is_deterministic_offline_and_contains_allowlist_and_dns():
    plan = plan_transparent_egress(["93.184.216.34"], 8899,
                                   uid="lasr", dns_servers=["1.1.1.1", "bad-host"],
                                   allow_hosts=["example.test"])
    assert plan["checksum"]
    assert plan == plan_transparent_egress(
        ["93.184.216.34"], 8899, uid="lasr",
        dns_servers=["1.1.1.1", "bad-host"], allow_hosts=["example.test"])
    assert "table inet lasr_egress" in plan["nftables"]
    assert "redirect to :8899" in plan["nftables"]
    assert "ip daddr 1.1.1.1 udp dport 53 accept" in plan["nftables"]
    assert "ip daddr 93.184.216.34 tcp dport {80, 443} accept" in plan["nftables"]
    assert "meta skuid \"lasr\" accept" in plan["nftables"]
    assert plan["dns_servers"] == ["1.1.1.1"]
    assert plan["documented_hosts"]["exact"] == ["example.test"]
    assert plan["requires_root"] is True


def test_plan_rejects_empty_allow_ips_and_bad_port():
    import pytest
    with pytest.raises(ValueError, match="allow IP"):
        plan_transparent_egress(["bad-ip"], 8899)
    with pytest.raises(ValueError, match="proxy_port"):
        plan_transparent_egress(["93.184.216.34"], 0)


def test_apply_refuses_without_explicit_flag_or_root(monkeypatch):
    plan = plan_transparent_egress(["93.184.216.34"], 8899)
    assert apply_transparent_egress(plan)["reason"] == "dry_run_only"
    monkeypatch.setattr("lasr.transparent_egress.os.geteuid", lambda: 1000)
    assert apply_transparent_egress(plan, apply=True)["reason"] == "root_required"
    monkeypatch.setattr("lasr.transparent_egress.os.geteuid", lambda: 0)
    monkeypatch.setattr("lasr.transparent_egress.shutil.which", lambda _: None)
    assert apply_transparent_egress(plan, apply=True)["reason"] == "nft_unavailable"


def test_verify_is_read_only_and_cli_plan():
    report = verify_transparent_egress(nft_binary="/nonexistent/nft")
    assert report["installed"] is False
    cmd = [sys.executable, "-m", "lasr.cli", "transparent-egress",
           "--ip", "93.184.216.34", "--host", "example.test",
           "--proxy-port", "8899", "--json"]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True,
                         timeout=30)
    data = json.loads(out.stdout)
    assert data["proxy_port"] == 8899
    assert "redirect to :8899" in data["nftables"]
