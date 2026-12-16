"""Likely impact of a change: changed Python modules, modules importing them, related tests.

Static only (AST imports and test naming); reported as "likely", never as certain.
"""

from __future__ import annotations

import ast
from pathlib import Path, PurePosixPath
from typing import Any

from revagent.discovery import Discovery, read_text
from revagent.inspection import is_test_file


def module_name(path: str) -> str | None:
    p = PurePosixPath(path)
    if p.suffix != ".py":
        return None
    parts = list(p.with_suffix("").parts)
    if parts and parts[0] in ("src", "lib"):
        parts = parts[1:]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts) or None


def _imports(text: str) -> set[str]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return set()
    out: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            out.add(node.module)
            out.update(f"{node.module}.{a.name}" for a in node.names)
    return out


def impacted(disc: Discovery, root: Path, changed: list[str]) -> dict[str, Any]:
    changed_mods = {m for p in changed if (m := module_name(p))}
    importers: dict[str, list[str]] = {}
    tests: set[str] = set()
    for f in disc.files:
        if not f.path.endswith(".py") or f.path in changed:
            continue
        imps = _imports(read_text(root, f.path))
        hit = sorted(m for m in changed_mods if any(i == m or i.startswith(m + ".") for i in imps))
        if hit:
            (tests.add(f.path) if is_test_file(f.path) else importers.setdefault(f.path, hit))
    for p in changed:
        stem = PurePosixPath(p).stem
        for f in disc.files:
            if PurePosixPath(f.path).name in (f"test_{stem}.py", f"{stem}_test.py"):
                tests.add(f.path)
        if is_test_file(p):
            tests.add(p)
    return {
        "changed_modules": sorted(changed_mods),
        "importing_modules": importers,
        "related_tests": sorted(tests),
        "note": "Static import graph and test naming; likely, not certain.",
    }
