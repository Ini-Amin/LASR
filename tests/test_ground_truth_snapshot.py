from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit, parse_qs


def test_official_offline_evidence_snapshot_is_coherent():
    root = Path(__file__).resolve().parents[1]
    artifact = json.loads((root / "artifacts/owasp-official/observation-samples.json").read_text())
    assert artifact["source_repo"] == "https://github.com/OWASP-Benchmark/BenchmarkJava"
    assert artifact["source_commit"] == "67d02cba2a29c55ad04dc8f721a178b96cc51204"
    assert len(artifact["labels_sha256"]) == 64
    roles = {"baseline": None, "positive": None, "safe": None}
    for item in artifact["samples"]:
        obs = item["actual_observation"]
        assert obs["status"] == 200
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", item["evidence_ref"])
        assert "claim_token" not in json.dumps(item)
        url = urlsplit(obs["final_url"])
        assert url.hostname == "localhost"
        test_id = url.path.rsplit("/", 1)[-1]
        assert re.fullmatch(r"BenchmarkTest00026|BenchmarkTest00430", test_id)
        value = parse_qs(url.query)[test_id][0]
        assert _normal_yes(value)
        rows = sorted(set(re.findall(r"(?m)^\s*(User\d+|foo)\s*$", obs["body"])))
        if value == "x":
            role = "baseline"
            assert rows == []
        elif test_id == "BenchmarkTest00026":
            role = "positive"
            assert rows == ["User01", "User02", "User03", "foo"]
        else:
            role = "safe"
            assert test_id == "BenchmarkTest00430"
            assert rows == []
        assert roles[role] is None
        roles[role] = item
    assert set(roles) == {"baseline", "positive", "safe"}
    assert all(roles.values())


def _normal_yes(value: str) -> bool:
    return value == "x" or value == "' OR '1'='1"
