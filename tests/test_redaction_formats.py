import pytest

from lasr.redaction import finalize_report_draft


@pytest.mark.parametrize("raw,forbidden", [
    ("Cookie: a=first; b=second", ["first", "second"]),
    ("Set-Cookie: session=secret; Path=/", ["secret"]),
    ("Authorization: Bearer abc", ["abc"]),
    ("Authorization: Basic YQ==", ["YQ=="]),
    ("-----BEGIN PRIVATE KEY-----\nsynthetic-pem\n-----END PRIVATE KEY-----", ["synthetic-pem"]),
    ("-----BEGIN RSA PRIVATE KEY-----\ntruncated-key", ["truncated-key"]),
    ("secret_key=abcdef123456", ["abcdef123456"]),
    ("aws_secret_key=abcdef123456", ["abcdef123456"]),
    ("passphrase=abcdef123456", ["abcdef123456"]),
    ('{"secret_key": "abcdef123456"}', ["abcdef123456"]),
    ("https://example.test/?secret_key=abcdef123456", ["abcdef123456"]),
])
def test_finalization_redacts_additional_credential_formats(raw, forbidden):
    original = {"summary": raw}
    artifact = finalize_report_draft(original)
    assert original["summary"] == raw
    assert "[REDACTED]" in artifact.content["summary"]
    assert all(value not in artifact.content["summary"] for value in forbidden)
    assert artifact.verify_output()
