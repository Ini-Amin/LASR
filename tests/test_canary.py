"""Hermetic tests for passive WAF vendor fingerprinting and blocking split."""
from __future__ import annotations

from lasr.canary import detect_canary, fingerprint_waf, rank_waf_hypotheses
from lasr.pacing import HostPacer, ProgramGuidelines


def _signals(**kwargs):
    return detect_canary(**kwargs)


def test_passive_cloudflare_is_detected_not_blocked():
    headers = {"Server": "cloudflare", "CF-Ray": "8abc123-SIN"}
    fp = fingerprint_waf(headers=headers, body="<html>welcome</html>")
    assert fp and fp["vendor"] == "cloudflare"
    assert fp["confidence"] == "high"
    signals = _signals(status=200, headers=headers, body="<html>welcome</html>")
    assert [s["signal"] for s in signals] == ["waf_detected"]
    assert signals[0]["vendor"] == "cloudflare"

    pacer = HostPacer(ProgramGuidelines(max_rps=10, pause_on_block=True))
    info = pacer.observe("example.test", 200, headers, signals)
    assert info["consecutive_blocks"] == 0
    assert info["paused_by_block"] is False


def test_blocking_challenge_is_waf_blocking_and_pauses_pacer():
    headers = {"CF-Mitigated": "challenge", "Server": "cloudflare"}
    body = "Attention Required! | Cloudflare"
    signals = _signals(status=403, headers=headers, body=body)
    blocking = [s for s in signals if s["signal"] == "waf_blocking"]
    assert blocking, signals
    assert blocking[0]["vendor"] == "cloudflare"
    assert blocking[0]["confidence"] == "high"
    assert not any(s["signal"] == "waf_detected" for s in signals)

    pacer = HostPacer(ProgramGuidelines(max_rps=10, pause_on_block=True,
                                        block_threshold=1, pause_seconds=30))
    info = pacer.observe("example.test", 403, headers, signals)
    assert info["blocked"] is True
    assert info["paused_by_block"] is True
    assert info["consecutive_blocks"] == 1


def test_rate_limit_429_without_vendor_is_still_blocking():
    signals = _signals(status=429, headers={}, body="slow down")
    assert [s["signal"] for s in signals] == ["waf_blocking"]
    assert signals[0]["vendor"] == ""
    assert signals[0]["confidence"] == "low"


def test_ordinary_200_page_mentions_do_not_trigger_canary():
    body = ("<html><title>CAPTCHA Bypass</title><body>"
            "Learn how Cloudflare captcha challenges work. "
            "A challenge required field is shown in the UI.</body></html>")
    assert _signals(status=200, headers={"Content-Type": "text/html"},
                    body=body) == []


def test_200_challenge_page_markers_are_specific():
    body = "<html><title>Just a moment...</title><div id='cf-challenge'></div></html>"
    signals = _signals(status=200, headers={}, body=body)
    assert any(s["signal"] == "waf_blocking" and s["vendor"] == "cloudflare"
               for s in signals), signals

    body_200 = "<html>normal page</html>"
    signals = _signals(status=200, headers={"cf-mitigated": "challenge"},
                       body=body_200)
    assert any(s["signal"] == "waf_blocking" for s in signals)


def test_vendor_fingerprints_cover_common_wafs():
    cases = [
        ({"X-Amzn-Waf-Action": "allow", "Server": "CloudFront",
          "X-Amz-Cf-Id": "abc"}, "aws"),
        ({"X-Akamai-Request-Id": "1.2", "Set-Cookie": "ak_bmsc=redacted"},
         "akamai"),
        ({"X-CDN": "Imperva", "X-Iinfo": "10-20"}, "imperva"),
        ({"X-Sucuri-Id": "block-123"}, "sucuri"),
        ({"X-WA-Info": "some info"}, "f5_bigip"),
        ({"X-Fastly-Request-Id": "abc"}, "fastly"),
        ({"X-Azure-Ref": "ref123"}, "azure_front_door"),
        ({"Set-Cookie": "datadome=redacted"}, "datadome"),
        ({"Server": "mod_security"}, "modsecurity"),
    ]
    for headers, expected in cases:
        fp = fingerprint_waf(headers=headers, body="")
        assert fp is not None, headers
        assert fp["vendor"] == expected, (headers, fp)
        assert fp["confidence"] in {"medium", "high"}
    # Header names are not evidence values; cookie values are not recorded.
    fp = fingerprint_waf(headers={"Set-Cookie": "ak_bmsc=redacted-secret"},
                         body="")
    assert "redacted-secret" not in " ".join(fp["evidence"])


def test_canary_metadata_never_stores_target_controlled_values():
    # Challenge header values are target-controlled text; only the matched
    # keyword category may be recorded, never the raw value.
    headers = {"CF-Mitigated": "challenge; session=s3cr3t-token-value",
               "Server": "cloudflare"}
    fp = fingerprint_waf(headers=headers, body="")
    assert fp and fp["challenge"]
    assert "s3cr3t-token-value" not in repr(fp)
    signals = _signals(status=200, headers=headers, body="<html>ok</html>")
    assert any(s["signal"] == "waf_blocking" for s in signals), signals
    assert "s3cr3t-token-value" not in repr(signals)

    # Redirect targets may carry tokens/codes in the query string; the
    # signal detail must not copy the Location value into stored metadata.
    signals = _signals(
        status=302,
        headers={"Location": "https://example.test/login?next=/dash"
                             "&token=SECRET_TOKEN_456"})
    assert [s["signal"] for s in signals] == ["auth_challenge"]
    assert "SECRET_TOKEN_456" not in repr(signals)
    assert "token=" not in repr(signals)


def test_waf_fingerprint_ranks_multiple_hypotheses():
    headers = {
        "CF-Ray": "8abc123-SIN", "Server": "cloudflare",
        "X-Amzn-Waf-Action": "allow", "X-Amz-Cf-Id": "abc",
        "X-Amz-Cf-Pop": "SIN1",
    }
    ranked = rank_waf_hypotheses(headers=headers, body="")
    assert [item["vendor"] for item in ranked[:2]] == ["aws", "cloudflare"]
    assert ranked[0]["confidence"] == "high"
    assert ranked[0]["score"] > ranked[1]["score"]
    assert fingerprint_waf(headers=headers, body="")["vendor"] == "aws"


def test_canary_exposes_ranked_candidates_and_advisory_only_remediation():
    headers = {"CF-Mitigated": "challenge", "Server": "cloudflare"}
    signals = _signals(status=403, headers=headers,
                       body="Attention Required! | Cloudflare")
    blocking = [s for s in signals if s["signal"] == "waf_blocking"][0]
    assert [c["vendor"] for c in blocking["candidates"][:1]] == ["cloudflare"]
    advisory = blocking["advisory"]
    assert advisory["advisory_only"] is True
    assert advisory["capabilities_needed"]
    assert advisory["fallback_ladder"]
    assert "backoff_pause" in advisory["fallback_ladder"]

    generic = _signals(status=429, headers={}, body="slow down")[0]
    assert generic["advisory"]["advisory_only"] is True
    assert "backoff_pause" in generic["advisory"]["fallback_ladder"]


def test_custom_policy_waf_marker_still_blocks():
    signals = _signals(status=418, headers={}, body="teapot challenge",
                       config={"waf_statuses": [403, 418, 429, 503],
                               "waf_markers": ["teapot"]})
    assert signals[0]["signal"] == "waf_blocking"
    assert signals[0]["vendor"] == ""
    assert "teapot" in signals[0]["markers"]
