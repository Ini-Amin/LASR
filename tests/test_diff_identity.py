"""Hermetic tests for content-addressed diff identity."""
from __future__ import annotations

import subprocess

from lasr.diff_identity import (diff_identity_from_text, git_diff_text,
                                verify_diff_identity,
                                working_tree_diff_identity)


def _git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, shell=False)


def test_text_identity_normalizes_line_endings_and_counts_lines():
    diff = ("diff --git a/app.py b/app.py\n"
            "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n"
            "-old\n+new\n context\n")
    first = diff_identity_from_text(diff)
    second = diff_identity_from_text(diff.replace("\n", "\r\n"))
    assert first == second
    assert first.files == ("app.py",)
    assert first.added_lines == 1 and first.removed_lines == 1
    assert verify_diff_identity(diff, first.sha256) is True
    assert verify_diff_identity(diff + "+extra\n", first.sha256) is False


def test_empty_diff_has_stable_identity():
    first = diff_identity_from_text("")
    second = diff_identity_from_text("\n")
    assert first.sha256 == second.sha256
    assert first.files == () and first.added_lines == 0


def test_working_tree_diff_identity_tracks_changes(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.name", "LASR Tests")
    _git(repo, "config", "user.email", "lasr-tests@example.invalid")
    (repo / "app.py").write_text("value = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    clean = working_tree_diff_identity(repo)
    assert clean.files == () and clean.added_lines == 0
    (repo / "app.py").write_text("value = 2\n", encoding="utf-8")
    changed = working_tree_diff_identity(repo)
    assert changed.files == ("app.py",)
    assert changed.added_lines == 1 and changed.removed_lines == 1
    assert changed.sha256 != clean.sha256
    assert verify_diff_identity(git_diff_text(repo), changed.sha256) is True
    staged = working_tree_diff_identity(repo, cached=True)
    assert staged.files == ()
