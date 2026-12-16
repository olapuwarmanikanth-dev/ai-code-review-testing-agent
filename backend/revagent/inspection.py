"""Repository inspection from file names and manifest contents. Never runs repository code."""

from __future__ import annotations

import json
import tomllib
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from revagent.discovery import Discovery, read_text

LANGUAGES = {
    ".py": "Python",
    ".pyi": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".go": "Go",
    ".java": "Java",
    ".kt": "Kotlin",
    ".rb": "Ruby",
    ".rs": "Rust",
    ".cs": "C#",
    ".php": "PHP",
    ".c": "C",
    ".h": "C",
    ".cpp": "C++",
    ".hpp": "C++",
    ".swift": "Swift",
    ".scala": "Scala",
    ".sh": "Shell",
    ".sql": "SQL",
}
MANIFESTS = {
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "Pipfile",
    "Pipfile.lock",
    "poetry.lock",
    "uv.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.mod",
    "go.sum",
    "Cargo.toml",
    "Cargo.lock",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Gemfile",
    "Gemfile.lock",
    "composer.json",
}
CI_PREFIXES = (".github/workflows/", ".circleci/", ".buildkite/")
CI_FILES = {
    ".gitlab-ci.yml",
    "azure-pipelines.yml",
    "Jenkinsfile",
    ".travis.yml",
    "bitbucket-pipelines.yml",
}


@dataclass
class Inspection:
    languages: dict[str, int] = field(default_factory=dict)  # language -> file count
    primary_language: str | None = None
    test_frameworks: list[str] = field(default_factory=list)
    test_files: list[str] = field(default_factory=list)
    manifests: list[str] = field(default_factory=list)
    ci: list[str] = field(default_factory=list)
    top_level: list[str] = field(default_factory=list)
    python_packages: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_test_file(path: str) -> bool:
    p = PurePosixPath(path)
    name = p.name
    return (
        (name.startswith("test_") and name.endswith(".py"))
        or name.endswith("_test.py")
        or any(
            name.endswith(s) for s in (".test.ts", ".test.tsx", ".spec.ts", ".test.js", ".spec.js")
        )
        or name.endswith("_test.go")
        or (name.endswith("Test.java"))
    )


def inspect_repo(disc: Discovery, read_files: bool = True) -> Inspection:
    paths = sorted(disc.paths)
    out = Inspection()
    counts: Counter[str] = Counter()
    for p in paths:
        lang = LANGUAGES.get(PurePosixPath(p).suffix.lower())
        if lang:
            counts[lang] += 1
    out.languages = dict(counts.most_common())
    out.primary_language = counts.most_common(1)[0][0] if counts else None
    out.test_files = [p for p in paths if is_test_file(p)]
    out.manifests = [p for p in paths if PurePosixPath(p).name in MANIFESTS]
    out.ci = [p for p in paths if p.startswith(CI_PREFIXES) or PurePosixPath(p).name in CI_FILES]
    out.top_level = sorted({p.split("/", 1)[0] + ("/" if "/" in p else "") for p in paths})
    out.python_packages = sorted(
        {str(PurePosixPath(p).parent) for p in paths if PurePosixPath(p).name == "__init__.py"}
    )
    out.test_frameworks = _frameworks(disc.root, paths) if read_files else _name_frameworks(paths)
    return out


def _name_frameworks(paths: list[str]) -> list[str]:
    names = {PurePosixPath(p).name for p in paths}
    found = {"pytest"} if names & {"pytest.ini", "conftest.py"} else set()
    if any(p.endswith(".py") and is_test_file(p) for p in paths) and not found:
        found.add("pytest (by test file names)")
    return sorted(found)


def _frameworks(root: Path, paths: list[str]) -> list[str]:
    found: set[str] = set()
    names = {PurePosixPath(p).name for p in paths}
    if names & {"pytest.ini", "conftest.py"}:
        found.add("pytest")
    for p in paths:
        name = PurePosixPath(p).name
        if name == "pyproject.toml":
            try:
                data = tomllib.loads(read_text(root, p))
            except tomllib.TOMLDecodeError:
                continue
            if "pytest" in data.get("tool", {}):
                found.add("pytest")
            deps = (
                " ".join(
                    str(d)
                    for group in (
                        data.get("project", {}).get("optional-dependencies", {}) or {}
                    ).values()
                    for d in group
                )
                + " "
                + " ".join(map(str, data.get("project", {}).get("dependencies", [])))
            )
            if "pytest" in deps:
                found.add("pytest")
        elif name in ("setup.cfg", "tox.ini") and "[tool:pytest]" in read_text(root, p):
            found.add("pytest")
        elif name == "package.json":
            try:
                pkg = json.loads(read_text(root, p))
            except json.JSONDecodeError:
                continue
            js_deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
            for fw in ("vitest", "jest", "mocha", "@playwright/test"):
                if fw in js_deps:
                    found.add(fw)
        elif name == "go.mod":
            found.add("go test")
    if any(p.endswith(".py") and is_test_file(p) for p in paths) and not found & {"pytest"}:
        found.add("pytest (by test file names)")
    return sorted(found)
