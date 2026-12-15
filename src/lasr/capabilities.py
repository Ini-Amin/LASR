from __future__ import annotations

from pathlib import Path

from .authorization import ScopeEnforcer
from .codegraph import CodeGraphIndexer, CodeGraphProjection
from .git_adapter import GitSnapshot


class ReadOnlySourceCapability:
    """Indexes an explicitly authorized local Git repository; it never executes project code."""

    name = "source.read_only.index"

    def __init__(self, policy: ScopeEnforcer, graph: CodeGraphProjection):
        self.policy = policy
        self.indexer = CodeGraphIndexer(graph)

    def execute(self, repository: str | Path) -> GitSnapshot:
        root = self.policy.authorize_repository(repository)
        return self.indexer.index_repository(root)
