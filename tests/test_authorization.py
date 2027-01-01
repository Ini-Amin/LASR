import json
from datetime import datetime, timezone

import pytest

from lasr.authorization import AuthorizationContext, ScopeEnforcer, ScopeViolation


def _scope(tmp_path, **overrides):
    repo = tmp_path / "repo"
    repo.mkdir()
    data = {
        "schema_version": 1,
        "engagement_id": "lab-1",
        "authorization_reference": "OWNER-APPROVAL-1",
        "authorized_by": "owner",
        "authorization_statement": "Read-only local lab testing.",
        "environment": "lab",
        "valid_from": "2026-01-01T00:00:00Z",
        "valid_until": "2099-01-01T00:00:00Z",
        "allowed_repo_roots": [str(repo)],
        "allowed_lab_origins": ["http://127.0.0.1:3000"],
        "allowed_path_prefixes": ["/api"],
        "allowed_methods": ["GET", "HEAD"],
        "max_requests": 10,
        "requests_per_second": 1000,
        "max_response_bytes": 4096,
    }
    data.update(overrides)
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path, repo


def test_authorization_accepts_only_explicit_repo_origin_and_path(tmp_path):
    path, repo = _scope(tmp_path)
    policy = ScopeEnforcer(AuthorizationContext.load(path))
    assert policy.authorize_repository(repo) == repo.resolve()
    target = policy.authorize_url("http://127.0.0.1:3000/api/health?view=summary", "GET")
    assert target.host == "127.0.0.1"
    assert target.request_target == "/api/health?view=summary"
    with pytest.raises(ScopeViolation, match="outside"):
        policy.authorize_repository(tmp_path)


def test_authorization_rejects_external_hosts_hostnames_and_state_changes(tmp_path):
    path, _ = _scope(tmp_path)
    policy = ScopeEnforcer(AuthorizationContext.load(path))
    for url in ("https://example.com/api/", "http://localhost:3000/api/", "http://127.0.0.1:3001/api/"):
        with pytest.raises(ScopeViolation):
            policy.authorize_url(url)
    with pytest.raises(ScopeViolation, match="not permitted"):
        policy.authorize_url("http://127.0.0.1:3000/api/", "POST")


def test_authorization_rejects_path_prefix_bypass_and_encoded_traversal(tmp_path):
    path, _ = _scope(tmp_path)
    policy = ScopeEnforcer(AuthorizationContext.load(path))
    for url in (
        "http://127.0.0.1:3000/admin",
        "http://127.0.0.1:3000/apix/health",
        "http://127.0.0.1:3000/api/%2e%2e/admin",
        "http://127.0.0.1:3000/api/%252e%252e/admin",
        "http://127.0.0.1:3000/api//admin",
    ):
        with pytest.raises(ScopeViolation):
            policy.authorize_url(url)


def test_authorization_validity_window_is_enforced(tmp_path):
    path, _ = _scope(tmp_path)
    policy = ScopeEnforcer(AuthorizationContext.load(path))
    # valid_until in `_scope` is 2099-01-01; this is past its expiry.
    expired = datetime(2100, 1, 1, tzinfo=timezone.utc)
    with pytest.raises(ScopeViolation, match="validity"):
        policy.authorize_url("http://127.0.0.1:3000/api/", now=expired)


def test_scope_file_refuses_non_loopback_or_dns_origins(tmp_path):
    path, _ = _scope(tmp_path, allowed_lab_origins=["http://example.com"])
    with pytest.raises(ValueError, match="loopback"):
        AuthorizationContext.load(path)


def test_scope_file_requires_explicit_path_prefixes(tmp_path):
    path, _ = _scope(tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["allowed_path_prefixes"]
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match="allowed_path_prefixes"):
        AuthorizationContext.load(path)


def test_scope_file_rejects_invalid_path_prefix_configuration(tmp_path):
    path, _ = _scope(tmp_path, allowed_path_prefixes="not-a-list")
    with pytest.raises(ValueError, match="non-empty list"):
        AuthorizationContext.load(path)


def test_scope_file_rejects_non_finite_request_rate(tmp_path):
    path, _ = _scope(tmp_path, requests_per_second="nan")
    with pytest.raises(ValueError, match="finite"):
        AuthorizationContext.load(path)


def test_scope_file_rejects_invalid_validity_order(tmp_path):
    path, _ = _scope(tmp_path, valid_from="2099-01-01T00:00:00Z", valid_until="2026-01-01T00:00:00Z")
    with pytest.raises(ValueError, match="precede"):
        AuthorizationContext.load(path)


def test_explicit_port_zero_is_rejected_in_scope_config(tmp_path):
    path, _ = _scope(tmp_path, allowed_lab_origins=["http://127.0.0.1:0"])
    with pytest.raises(ValueError, match="port"):
        AuthorizationContext.load(path)


def test_explicit_port_zero_is_rejected_in_target_url(tmp_path):
    path, _ = _scope(tmp_path)
    policy = ScopeEnforcer(AuthorizationContext.load(path))
    with pytest.raises(ScopeViolation, match="port"):
        policy.authorize_url("http://127.0.0.1:0/api/")
