"""Tests for the documented read-only source capability library API."""
from __future__ import annotations

import json
import subprocess

import pytest

from lasr.authorization import (AuthorizationContext, ScopeEnforcer,
                                ScopeViolation)
from lasr.capabilities import ReadOnlySourceCapability
from lasr.codegraph import CodeGraphProjection
from lasr.store import EventStore


def _repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init"], check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "LASR"],
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(["git", "-C", str(repo), "config", "user.email",
                    "lasr@example.invalid"], check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    (repo / "app.py").write_text(
        "def helper(value):\n    return value + 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "initial"],
                   check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return repo


def _context(tmp_path, repo):
    data = {
        "schema_version": 1,
        "engagement_id": "lab-cap",
        "authorization_reference": "OWNER-APPROVAL-1",
        "authorized_by": "owner",
        "authorization_statement": "Read-only local lab source indexing.",
        "environment": "lab",
        "valid_from": "2026-01-01T00:00:00Z",
        "valid_until": "2027-01-01T00:00:00Z",
        "allowed_repo_roots": [str(repo)],
        "allowed_lab_origins": ["http://127.0.0.1:3000"],
        "allowed_path_prefixes": ["/api"],
        "allowed_methods": ["GET", "HEAD"],
        "max_requests": 10,
        "requests_per_second": 1000,
        "max_response_bytes": 4096,
    }
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return AuthorizationContext.load(path)


def test_read_only_source_capability_indexes_authorized_repository(tmp_path):
    repo = _repo(tmp_path)
    store = EventStore(tmp_path / "lasr.db")
    try:
        graph = CodeGraphProjection(store)
        policy = ScopeEnforcer(_context(tmp_path, repo))
        capability = ReadOnlySourceCapability(policy, graph)
        assert capability.name == "source.read_only.index"
        snapshot = capability.execute(repo)
        assert snapshot.root == repo.resolve()
        assert len(snapshot.commit) == 40
        assert "app.py" in snapshot.files
        file_nodes = graph.list_nodes(node_type="file")
        assert any(node.attributes.get("path") == "app.py"
                   for node in file_nodes)
        function_nodes = graph.list_nodes(node_type="function")
        assert any(node.label == "helper" for node in function_nodes)
    finally:
        store.close()


def test_read_only_source_capability_rejects_unauthorized_repository(tmp_path):
    repo = _repo(tmp_path)
    other = tmp_path / "outside"
    other.mkdir()
    store = EventStore(tmp_path / "lasr.db")
    try:
        capability = ReadOnlySourceCapability(
            ScopeEnforcer(_context(tmp_path, repo)),
            CodeGraphProjection(store))
        with pytest.raises(ScopeViolation, match="outside"):
            capability.execute(other)
    finally:
        store.close()
