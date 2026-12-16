"""Safe file discovery: never follows links out of the root, skips secrets, binaries, vendor
folders and oversized files, and records why each skipped file was skipped."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "vendor",
    "third_party",
    ".venv",
    "venv",
    "env",
    "dist",
    "build",
    "__pycache__",
    ".tox",
    ".nox",
    "site-packages",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".idea",
    ".vscode",
    "coverage",
    "htmlcov",
    ".next",
}
SECRET_GLOBS = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "id_rsa*",
    "id_dsa*",
    "id_ecdsa*",
    "id_ed25519*",
    "*.p12",
    "*.pfx",
    "*.keystore",
    "*.jks",
    "credentials*.json",
    "*secret*.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".htpasswd",
    "*.kdbx",
)
SECRET_ALLOW = (".env.example", ".env.sample", ".env.template")
BINARY_EXTS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".bmp",
    ".ico",
    ".webp",
    ".pdf",
    ".zip",
    ".gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".jar",
    ".war",
    ".class",
    ".so",
    ".dll",
    ".dylib",
    ".exe",
    ".bin",
    ".o",
    ".a",
    ".pyc",
    ".pyo",
    ".whl",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".mp3",
    ".mp4",
    ".mov",
    ".avi",
    ".wav",
    ".sqlite",
    ".db",
    ".parquet",
    ".npy",
    ".pkl",
}


@dataclass(frozen=True)
class FileEntry:
    path: str  # POSIX path relative to the root
    size: int
    sha256: str


@dataclass(frozen=True)
class Skipped:
    path: str
    reason: str  # vcs_or_vendor | secret | binary | too_large | limit | outside_root | time_budget
    detail: str = ""


@dataclass
class Discovery:
    root: Path
    files: list[FileEntry] = field(default_factory=list)
    skipped: list[Skipped] = field(default_factory=list)
    limits_hit: list[str] = field(default_factory=list)

    @property
    def paths(self) -> set[str]:
        return {f.path for f in self.files}


@dataclass(frozen=True)
class Limits:
    max_file_bytes: int = 512 * 1024
    max_files: int = 5000
    max_total_bytes: int = 50 * 1024 * 1024
    time_budget_s: float = 300.0


def is_secret_name(name: str) -> bool:
    lower = name.lower()
    if lower in SECRET_ALLOW:
        return False
    return any(fnmatch.fnmatch(lower, g) for g in SECRET_GLOBS)


def looks_binary(head: bytes) -> bool:
    return b"\x00" in head


def safe_relpath(root: Path, candidate: str) -> str | None:
    """Normalise a repository-relative path; None if it is absolute or escapes the root."""
    normalised = candidate.replace("\\", "/")
    if not normalised or normalised.startswith("/") or re.match(r"^[A-Za-z]:", normalised):
        return None
    p = PurePosixPath(normalised)
    if any(part == ".." for part in p.parts):
        return None
    resolved = (root / Path(*p.parts)).resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        return None
    return p.as_posix()


def discover(root: Path, limits: Limits | None = None) -> Discovery:
    limits = limits or Limits()
    root = root.resolve()
    result = Discovery(root=root)
    total = 0
    deadline = time.monotonic() + limits.time_budget_s
    stop_reason: str | None = None

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        rel_dir = current.relative_to(root)
        kept_dirs = []
        for d in sorted(dirnames):
            rel = (rel_dir / d).as_posix()
            if d in SKIP_DIRS or d.endswith(".egg-info"):
                result.skipped.append(Skipped(rel + "/", "vcs_or_vendor"))
            elif (current / d).is_symlink():
                result.skipped.append(Skipped(rel + "/", "outside_root", "symlinked directory"))
            else:
                kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for name in sorted(filenames):
            full = current / name
            rel = (rel_dir / name).as_posix()
            if stop_reason:
                result.skipped.append(Skipped(rel, stop_reason))
                continue
            if time.monotonic() > deadline:
                stop_reason = "time_budget"
                result.limits_hit.append("time_budget")
                result.skipped.append(Skipped(rel, stop_reason))
                continue
            if full.is_symlink():
                try:
                    full.resolve().relative_to(root)
                    result.skipped.append(Skipped(rel, "outside_root", "symlink (not followed)"))
                except ValueError:
                    result.skipped.append(Skipped(rel, "outside_root", "symlink leaves the root"))
                continue
            if is_secret_name(name):
                result.skipped.append(Skipped(rel, "secret"))
                continue
            if full.suffix.lower() in BINARY_EXTS:
                result.skipped.append(Skipped(rel, "binary", "extension"))
                continue
            try:
                size = full.stat().st_size
            except OSError as exc:
                result.skipped.append(Skipped(rel, "unreadable", type(exc).__name__))
                continue
            if size > limits.max_file_bytes:
                result.skipped.append(Skipped(rel, "too_large", f"{size} bytes"))
                continue
            if len(result.files) >= limits.max_files:
                if "max_files" not in result.limits_hit:
                    result.limits_hit.append("max_files")
                result.skipped.append(Skipped(rel, "limit", "max_files"))
                continue
            if total + size > limits.max_total_bytes:
                if "max_total_bytes" not in result.limits_hit:
                    result.limits_hit.append("max_total_bytes")
                result.skipped.append(Skipped(rel, "limit", "max_total_bytes"))
                continue
            data = full.read_bytes()
            if looks_binary(data[:8192]):
                result.skipped.append(Skipped(rel, "binary", "NUL byte"))
                continue
            total += size
            result.files.append(FileEntry(rel, size, hashlib.sha256(data).hexdigest()))
    return result


def read_text(root: Path, rel: str) -> str:
    """Read a discovered file as text (invalid UTF-8 replaced)."""
    safe = safe_relpath(root, rel)
    if safe is None:
        raise ValueError(f"unsafe path: {rel!r}")
    return (root / safe).read_bytes().decode("utf-8", errors="replace")
