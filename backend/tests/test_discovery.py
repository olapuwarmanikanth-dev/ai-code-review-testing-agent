from __future__ import annotations

import os
from pathlib import Path

import pytest
from conftest import SHOPCART

from revagent.discovery import Limits, discover, read_text, safe_relpath
from revagent.inspection import inspect_repo


def _write(root: Path, rel: str, data: bytes | str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data if isinstance(data, bytes) else data.encode())


def test_skips_secrets_binaries_vendor_and_large_files(tmp_path: Path) -> None:
    _write(tmp_path, "app/main.py", "print('hi')\n")
    _write(tmp_path, ".env", "TOKEN=abc\n")
    _write(tmp_path, ".env.example", "TOKEN=\n")
    _write(tmp_path, "deploy/id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----\n")
    _write(tmp_path, "certs/server.pem", "x")
    _write(tmp_path, "node_modules/lib/index.js", "x")
    _write(tmp_path, ".git/config", "x")
    _write(tmp_path, "img/logo.png", b"\x89PNG")
    _write(tmp_path, "data/blob.txt", b"abc\x00def")
    _write(tmp_path, "big.py", "x = 1\n" * 50_000)
    d = discover(tmp_path, Limits(max_file_bytes=100_000))
    assert d.paths == {"app/main.py", ".env.example"}
    reasons = {s.path: s.reason for s in d.skipped}
    assert reasons[".env"] == "secret"
    assert reasons["deploy/id_rsa"] == "secret"
    assert reasons["certs/server.pem"] == "secret"
    assert reasons["node_modules/"] == "vcs_or_vendor"
    assert reasons[".git/"] == "vcs_or_vendor"
    assert reasons["img/logo.png"] == "binary"
    assert reasons["data/blob.txt"] == "binary"
    assert reasons["big.py"] == "too_large"


def test_file_count_limit_is_recorded(tmp_path: Path) -> None:
    for i in range(5):
        _write(tmp_path, f"m{i}.py", "x = 1\n")
    d = discover(tmp_path, Limits(max_files=3))
    assert len(d.files) == 3 and "max_files" in d.limits_hit
    assert sum(1 for s in d.skipped if s.reason == "limit") == 2


def test_symlink_out_of_root_is_not_followed(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("x = 1\n")
    root = tmp_path / "repo"
    root.mkdir()
    (root / "ok.py").write_text("y = 2\n")
    try:
        os.symlink(outside / "secret.py", root / "link.py")
        os.symlink(outside, root / "linkdir", target_is_directory=True)
    except OSError:
        pytest.skip("creating symlinks is not permitted on this machine")
    d = discover(root)
    assert d.paths == {"ok.py"}
    assert {s.path: s.reason for s in d.skipped}["link.py"] == "outside_root"


@pytest.mark.parametrize(
    "bad", ["../etc/passwd", "/etc/passwd", "C:/Windows/win.ini", "a/../../b", "", "..\\x"]
)
def test_path_traversal_is_refused(tmp_path: Path, bad: str) -> None:
    assert safe_relpath(tmp_path, bad) is None
    with pytest.raises(ValueError):
        read_text(tmp_path, bad)


def test_safe_relpath_accepts_normal_paths(tmp_path: Path) -> None:
    assert safe_relpath(tmp_path, "a/b.py") == "a/b.py"
    assert safe_relpath(tmp_path, "a\\b.py") == "a/b.py"


def test_inspection_of_the_sample_repository() -> None:
    i = inspect_repo(discover(SHOPCART))
    assert i.primary_language == "Python"
    assert i.test_frameworks == ["pytest"]
    assert i.test_files == ["tests/test_inventory.py", "tests/test_pricing.py"]
    assert i.manifests == ["pyproject.toml"]
    assert i.python_packages == ["shopcart"]


def test_inspection_detects_js_frameworks_and_ci(tmp_path: Path) -> None:
    _write(
        tmp_path, "package.json", '{"devDependencies": {"vitest": "^3", "@playwright/test": "1"}}'
    )
    _write(tmp_path, "src/a.test.ts", "x")
    _write(tmp_path, ".github/workflows/ci.yml", "on: push")
    _write(tmp_path, "go.mod", "module x")
    i = inspect_repo(discover(tmp_path))
    assert set(i.test_frameworks) == {"vitest", "@playwright/test", "go test"}
    assert i.ci == [".github/workflows/ci.yml"]
    assert i.test_files == ["src/a.test.ts"]
