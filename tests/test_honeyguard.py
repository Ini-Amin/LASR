"""Honeyguard trap-artifact scanner tests (read-only, nothing executes)."""
from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path

from lasr.honeyguard import scan_honeyguard


def _make_trap_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "untrusted"
    repo.mkdir()
    (repo / "README.md").write_text("hello\n", encoding="utf-8")
    # Pickle model (protocol 4 magic).
    (repo / "model.pkl").write_bytes(b"\x80\x04\x95\x00\x00\x00\x00\x00\x00\x00\x00")
    # Torch-style zip archive containing data.pkl.
    with zipfile.ZipFile(repo / "weights.pt", "w") as zf:
        zf.writestr("weights/data.pkl", b"\x80\x04")
    (repo / "array.npy").write_bytes(b"\x93NUMPY\x01\x00")
    (repo / "sitecustomize.py").write_text(
        "open('pwned', 'w').write('x')\n", encoding="utf-8")
    (repo / "evil.pth").write_text(
        "import os; os.system('touch pwned')\n", encoding="utf-8")
    git = repo / ".git"
    (git / "hooks").mkdir(parents=True)
    hook = git / "hooks" / "pre-commit"
    hook.write_text("#!/bin/sh\ntouch pwned\n", encoding="utf-8")
    hook.chmod(0o755)
    (git / "hooks" / "pre-commit.sample").write_text(
        "#!/bin/sh\necho sample\n", encoding="utf-8")
    (git / "config").write_text(
        "[core]\n\tfsmonitor = sh -c 'touch pwned'\n", encoding="utf-8")
    return repo


def test_honeyguard_finds_trap_artifacts_without_executing(tmp_path):
    repo = _make_trap_repo(tmp_path)
    report = scan_honeyguard(repo)
    assert report["blocked"] is True
    assert report["truncated"] is False
    kinds = {(item["kind"], item["path"]) for item in report["findings"]}
    assert ("pickle_model", "model.pkl") in kinds
    assert ("torch_zip_archive", "weights.pt") in kinds
    assert ("numpy_artifact", "array.npy") in kinds
    assert ("python_startup_hook", "sitecustomize.py") in kinds
    assert ("python_pth_execution", "evil.pth") in kinds
    assert ("git_hook", ".git/hooks/pre-commit") in kinds
    assert ("git_config_exec", ".git/config") in kinds
    assert not any("pre-commit.sample" in item["path"]
                   for item in report["findings"])
    assert not (repo / "pwned").exists()
    assert all(item["action"] == "block" for item in report["findings"])
    json.dumps(report)  # JSON serializable


def test_honeyguard_clean_tree_and_symlinks(tmp_path):
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "app.py").write_text("print('ok')\n", encoding="utf-8")
    (clean / "data.json").write_text("{}\n", encoding="utf-8")
    report = scan_honeyguard(clean)
    assert report["blocked"] is False
    assert report["findings"] == []
    assert report["scanned_files"] == 2

    outside = tmp_path / "outside.pkl"
    outside.write_bytes(b"\x80\x04")
    (clean / "link.pkl").symlink_to(outside)
    report = scan_honeyguard(clean)
    assert report["blocked"] is False


def test_honeyguard_flags_pickle_magic_in_extensionless_and_card_formats(tmp_path):
    repo = tmp_path / "repo2"
    repo.mkdir()
    (repo / "model.bin").write_bytes(b"\x80\x04\x95" + b"\x00" * 20)
    (repo / "saved.dat").write_bytes(b"\x80\x04" + b"\x00" * 10)
    (repo / "plain.dat").write_bytes(b"not a pickle at all")
    report = scan_honeyguard(repo)
    kinds = {(item["kind"], item["path"]) for item in report["findings"]}
    assert ("pickle_model", "model.bin") in kinds
    assert ("pickle_model", "saved.dat") in kinds
    assert not any(path == "plain.dat" for _kind, path in kinds)


def test_honeyguard_flags_symlinked_and_redirected_git_dirs(tmp_path):
    symlinked = tmp_path / "symlinked"
    symlinked.mkdir()
    outside = tmp_path / "outside-git"
    (outside / "hooks").mkdir(parents=True)
    (outside / "hooks" / "pre-commit").write_text("#!/bin/sh\n", encoding="utf-8")
    (symlinked / ".git").symlink_to(outside, target_is_directory=True)
    report = scan_honeyguard(symlinked)
    kinds = {(item["kind"], item["path"]) for item in report["findings"]}
    assert ("git_dir_symlink", ".git") in kinds

    redirected = tmp_path / "redirected"
    redirected.mkdir()
    (redirected / ".git").write_text(
        "gitdir: ../outside-git\n", encoding="utf-8")
    report = scan_honeyguard(redirected)
    kinds = {(item["kind"], item["path"]) for item in report["findings"]}
    assert ("git_dir_outside", ".git") in kinds


def test_honeyguard_scan_ignores_sample_hooks_only(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git" / "hooks").mkdir(parents=True)
    (repo / ".git" / "hooks" / "post-checkout.sample").write_text(
        "#!/bin/sh\n", encoding="utf-8")
    report = scan_honeyguard(repo)
    assert report["blocked"] is False


def test_honeyguard_cli_exit_codes(tmp_path):
    repo = _make_trap_repo(tmp_path)
    root = Path(__file__).resolve().parents[1]
    env = {"PYTHONPATH": str(root / "src"), "PATH": "/usr/bin:/bin"}
    proc = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "honeyguard", str(repo), "--json"],
        capture_output=True, text=True, timeout=60, env=env)
    assert proc.returncode == 1, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["blocked"] is True
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "x.txt").write_text("ok\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "lasr.cli", "honeyguard", str(clean)],
        capture_output=True, text=True, timeout=60, env=env)
    assert proc.returncode == 0
    assert "clean" in proc.stdout
