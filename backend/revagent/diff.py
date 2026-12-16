"""Unified diff parser (git and plain `diff -u` output).

Hunk bodies are read by their declared line counts, so content lines that happen to start with
"---" or "+++" are never mistaken for file headers.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$")
_GIT = re.compile(r"^diff --git a/(.+) b/(.+)$")


class DiffError(ValueError):
    pass


@dataclass
class Hunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str
    lines: list[str] = field(default_factory=list)


@dataclass
class FileDiff:
    old_path: str | None  # None for a new file
    new_path: str | None  # None for a deleted file
    status: str = "modified"  # added | deleted | modified | renamed
    binary: bool = False
    hunks: list[Hunk] = field(default_factory=list)
    added: dict[int, str] = field(default_factory=dict)  # new line number -> text
    removed: dict[int, str] = field(default_factory=dict)  # old line number -> text

    @property
    def path(self) -> str:
        return self.new_path or self.old_path or ""

    def context_lines(self, window: int = 3) -> set[int]:
        """New-file line numbers in or near a hunk."""
        out: set[int] = set()
        for h in self.hunks:
            start = max(1, h.new_start - window)
            out.update(range(start, h.new_start + max(h.new_count, 1) + window))
        return out


@dataclass
class Diff:
    files: list[FileDiff]
    sha256: str

    def by_path(self) -> dict[str, FileDiff]:
        return {f.path: f for f in self.files}


def _path(raw: str) -> str | None:
    raw = raw.split("\t", 1)[0].strip()
    if raw == "/dev/null":
        return None
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        raw = raw[1:-1]
    if raw.startswith(("a/", "b/")):
        raw = raw[2:]
    return raw


def parse_diff(text: str, max_bytes: int | None = None) -> Diff:
    data = text.encode("utf-8", errors="replace")
    if max_bytes is not None and len(data) > max_bytes:
        raise DiffError(f"diff is {len(data)} bytes; the limit is {max_bytes}")
    lines = text.splitlines()
    files: list[FileDiff] = []
    cur: FileDiff | None = None
    i = 0
    while i < len(lines):
        line = lines[i]
        if m := _GIT.match(line):
            cur = FileDiff(old_path=m.group(1), new_path=m.group(2))
            files.append(cur)
        elif line.startswith("new file mode") and cur is not None:
            cur.status = "added"
        elif line.startswith("deleted file mode") and cur is not None:
            cur.status = "deleted"
        elif line.startswith("rename from ") and cur is not None:
            cur.old_path, cur.status = line[12:], "renamed"
        elif line.startswith("rename to ") and cur is not None:
            cur.new_path, cur.status = line[10:], "renamed"
        elif line.startswith("Binary files ") and cur is not None:
            cur.binary = True
        elif line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            old, new = _path(line[4:]), _path(lines[i + 1][4:])
            if cur is None or cur.hunks:  # plain `diff -u` output has no "diff --git" line
                cur = FileDiff(old_path=old, new_path=new)
                files.append(cur)
            cur.old_path, cur.new_path = old, new
            if old is None:
                cur.status = "added"
            elif new is None:
                cur.status = "deleted"
            elif old != new:
                cur.status = "renamed"
            i += 2
            continue
        elif (m := _HUNK.match(line)) and cur is not None:
            hunk = Hunk(
                old_start=int(m.group(1)),
                old_count=int(m.group(2)) if m.group(2) is not None else 1,
                new_start=int(m.group(3)),
                new_count=int(m.group(4)) if m.group(4) is not None else 1,
                header=m.group(5).strip(),
            )
            cur.hunks.append(hunk)
            i = _read_hunk(lines, i + 1, cur, hunk)
            continue
        i += 1

    files = [f for f in files if f.path]
    if not files and text.strip():
        raise DiffError("no file sections found; is this a unified diff?")
    return Diff(files=files, sha256=hashlib.sha256(data).hexdigest())


def _read_hunk(lines: list[str], i: int, cur: FileDiff, hunk: Hunk) -> int:
    old_left, new_left = hunk.old_count, hunk.new_count
    old_no, new_no = hunk.old_start, hunk.new_start
    while i < len(lines) and (old_left > 0 or new_left > 0):
        line = lines[i]
        tag = line[:1]
        if tag == "\\":  # "\ No newline at end of file"
            i += 1
            continue
        if tag == "+":
            cur.added[new_no] = line[1:]
            new_no += 1
            new_left -= 1
        elif tag == "-":
            cur.removed[old_no] = line[1:]
            old_no += 1
            old_left -= 1
        elif tag in (" ", ""):
            old_no += 1
            new_no += 1
            old_left -= 1
            new_left -= 1
        else:
            raise DiffError(f"unexpected line in hunk at line {i + 1}: {line[:40]!r}")
        hunk.lines.append(line)
        i += 1
    if old_left > 0 or new_left > 0:
        raise DiffError(f"hunk at {cur.path}:{hunk.new_start} is truncated")
    # Trailing "\ No newline" after the last line.
    while i < len(lines) and lines[i].startswith("\\"):
        i += 1
    return i
