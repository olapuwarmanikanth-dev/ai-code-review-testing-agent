"""Fixed registry of tools and their output parsers.

Tools are chosen by name only. argv templates contain no shell and only these placeholders:
{python} (interpreter in the sandbox), {out} (writable output directory).
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET  # noqa: S405 - parses our own JUnit file, not network input
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from revagent.findings import Finding, Severity
from revagent.redact import redact


class UnknownTool(ValueError):
    pass


@dataclass(frozen=True)
class Step:
    argv: tuple[str, ...]


@dataclass(frozen=True)
class ToolSpec:
    name: str
    steps: tuple[Step, ...]
    parser: Callable[[str, Path, Path], list[Finding]]  # (stdout, out_dir, workdir)
    runs_repo_code: bool
    version_argv: tuple[str, ...]
    needs_language: str = "Python"
    description: str = ""


def _rel(path: str, workdir: Path) -> str:
    p = path.replace("\\", "/")
    for prefix in (str(workdir).replace("\\", "/") + "/", "/src/", "./"):
        if p.startswith(prefix):
            p = p[len(prefix) :]
    return p


# --- ruff ---------------------------------------------------------------------------------------


def parse_ruff(stdout: str, out: Path, workdir: Path) -> list[Finding]:
    try:
        items = json.loads(stdout or "[]")
    except json.JSONDecodeError:
        return []
    findings = []
    for it in items:
        code = it.get("code") or "ruff"
        serious = code[:1] in ("F", "B") or code.startswith(("E9", "E7", "S"))
        severity: Severity = "medium" if serious else "low"
        cat = "security" if code.startswith("S") else ("bug" if code[:1] in ("F", "B") else "lint")
        loc, end = it.get("location", {}), it.get("end_location", {})
        findings.append(
            Finding(
                kind="tool",
                tool="ruff",
                rule_id=f"ruff:{code}",
                category=cat,
                severity=severity,
                confidence="high",
                title=f"{code} {it.get('message', '')}".strip(),
                path=_rel(it.get("filename", ""), workdir),
                start_line=loc.get("row"),
                end_line=end.get("row") or loc.get("row"),
                explanation=it.get("message", ""),
                extra={"url": it.get("url"), "column": loc.get("column")},
            )
        )
    return findings


def parse_ruff_format(stdout: str, out: Path, workdir: Path) -> list[Finding]:
    files = sorted({m.group(1) for m in re.finditer(r"^Would reformat: (.+)$", stdout, re.M)})
    return [
        Finding(
            kind="tool",
            tool="ruff-format",
            rule_id="ruff-format",
            category="style",
            severity="info",
            confidence="high",
            title="File is not formatted",
            path=_rel(f.strip(), workdir),
            start_line=None,
            explanation="`ruff format --check` would reformat this file.",
        )
        for f in files
    ]


# --- bandit -------------------------------------------------------------------------------------

_BANDIT_SEV = {
    ("HIGH", "HIGH"): "high",
    ("HIGH", "MEDIUM"): "high",
    ("MEDIUM", "HIGH"): "medium",
    ("MEDIUM", "MEDIUM"): "medium",
}


def parse_bandit(stdout: str, out: Path, workdir: Path) -> list[Finding]:
    try:
        data = json.loads(stdout or "{}")
    except json.JSONDecodeError:
        return []
    findings = []
    for r in data.get("results", []):
        sev = _BANDIT_SEV.get((r.get("issue_severity"), r.get("issue_confidence")), "low")
        lines = r.get("line_range") or [r.get("line_number")]
        findings.append(
            Finding(
                kind="tool",
                tool="bandit",
                rule_id=f"bandit:{r.get('test_id')}",
                category="security",
                severity=sev,  # type: ignore[arg-type]
                confidence=str(r.get("issue_confidence", "MEDIUM")).lower(),  # type: ignore[arg-type]
                title=f"{r.get('test_id')} {r.get('test_name')}",
                path=_rel(r.get("filename", ""), workdir),
                start_line=r.get("line_number"),
                end_line=max(lines) if lines else None,
                explanation=redact(r.get("issue_text", "")),
                extra={
                    "cwe": (r.get("issue_cwe") or {}).get("id"),
                    "more_info": r.get("more_info"),
                },
            )
        )
    return findings


# --- mypy ---------------------------------------------------------------------------------------


def parse_mypy(stdout: str, out: Path, workdir: Path) -> list[Finding]:
    findings = []
    for line in stdout.splitlines():
        try:
            it = json.loads(line)
        except json.JSONDecodeError:
            continue
        if it.get("severity") != "error":
            continue
        findings.append(
            Finding(
                kind="tool",
                tool="mypy",
                rule_id=f"mypy:{it.get('code') or 'error'}",
                category="type",
                severity="medium",
                confidence="high",
                title=it.get("message", "")[:200],
                path=_rel(it.get("file", ""), workdir),
                start_line=it.get("line"),
                end_line=it.get("line"),
                explanation=it.get("message", ""),
                extra={"hint": it.get("hint")},
            )
        )
    return findings


# --- pytest (JUnit XML) + coverage --------------------------------------------------------------

_CAUSES = [
    ("AssertionError", "assertion failed: the code returned something the test did not expect"),
    ("ImportError", "import failed: missing module or dependency"),
    ("ModuleNotFoundError", "import failed: missing module or dependency"),
    ("TimeoutError", "timed out"),
    ("AttributeError", "attribute missing: API changed or wrong object type"),
    ("TypeError", "wrong argument or return type"),
    ("KeyError", "missing key"),
    ("ValueError", "invalid value"),
]


def likely_cause(message: str) -> str:
    for exc, cause in _CAUSES:
        if exc in message:
            return cause
    return "unexpected exception" if message else "unknown"


def parse_junit(stdout: str, out: Path, workdir: Path) -> list[Finding]:
    path = out / "junit.xml"
    if not path.exists():
        return []
    root = ET.parse(path).getroot()  # noqa: S314 - file written by pytest in our output dir
    findings = []
    for case in root.iter("testcase"):
        problem = case.find("failure")
        kind = "failure"
        if problem is None:
            problem = case.find("error")
            kind = "error"
        if problem is None:
            continue
        file_attr = case.get("file") or (case.get("classname", "").replace(".", "/") + ".py")
        message = (problem.get("message") or "").strip()
        text = problem.text or ""
        line = _test_line(workdir, file_attr, case.get("name", ""), case.get("line"))
        findings.append(
            Finding(
                kind="tool",
                tool="pytest",
                rule_id=f"pytest:{kind}",
                category="test-failure",
                severity="high" if kind == "failure" else "medium",
                confidence="high",
                title=f"Test {kind}: {case.get('name')}",
                path=_rel(file_attr, workdir),
                start_line=line,
                end_line=line,
                confirmed=kind == "failure",
                explanation=redact(message[:500]),
                reproduction=f"python -m pytest '{_rel(file_attr, workdir)}::{case.get('name')}'",
                extra={
                    "likely_cause": likely_cause(message + text),
                    "trace_tail": redact(text[-1500:]),
                },
            )
        )
    return findings


def _test_line(workdir: Path, rel: str, name: str, line_attr: str | None) -> int | None:
    base = name.split("[", 1)[0]
    try:
        for no, line in enumerate((workdir / rel).read_text("utf-8", "replace").splitlines(), 1):
            if re.match(rf"\s*(async\s+)?def {re.escape(base)}\(", line):
                return no
    except OSError:
        pass
    return int(line_attr) + 1 if line_attr and line_attr.isdigit() else None


def read_coverage(out: Path, workdir: Path) -> dict[str, dict[str, Any]]:
    path = out / "coverage.json"
    if not path.exists():
        return {}
    data = json.loads(path.read_text("utf-8"))
    return {
        _rel(f, workdir): {
            "executed": set(v.get("executed_lines", [])),
            "missing": set(v.get("missing_lines", [])),
            "percent": v.get("summary", {}).get("percent_covered"),
        }
        for f, v in data.get("files", {}).items()
    }


# --- registry -----------------------------------------------------------------------------------

REGISTRY: dict[str, ToolSpec] = {
    "ruff": ToolSpec(
        "ruff",
        (
            Step(
                (
                    "{python}",
                    "-m",
                    "ruff",
                    "check",
                    "--output-format",
                    "json",
                    "--no-cache",
                    "--exit-zero",
                    ".",
                )
            ),
        ),
        parse_ruff,
        runs_repo_code=False,
        version_argv=("{python}", "-m", "ruff", "--version"),
        description="lint (does not import repository code)",
    ),
    "ruff-format": ToolSpec(
        "ruff-format",
        (Step(("{python}", "-m", "ruff", "format", "--check", "--no-cache", ".")),),
        parse_ruff_format,
        runs_repo_code=False,
        version_argv=("{python}", "-m", "ruff", "--version"),
        description="formatting check",
    ),
    "bandit": ToolSpec(
        "bandit",
        (
            Step(
                (
                    "{python}",
                    "-m",
                    "bandit",
                    "-r",
                    "-f",
                    "json",
                    "-q",
                    "--exit-zero",
                    "-x",
                    "./tests,./test",
                    ".",
                )
            ),
        ),
        parse_bandit,
        runs_repo_code=False,
        version_argv=("{python}", "-m", "bandit", "--version"),
        description="security lint (does not import repository code)",
    ),
    "mypy": ToolSpec(
        "mypy",
        (
            Step(
                (
                    "{python}",
                    "-m",
                    "mypy",
                    "--output",
                    "json",
                    "--no-error-summary",
                    "--cache-dir",
                    "{out}/mypy-cache",
                    "--ignore-missing-imports",
                    ".",
                )
            ),
        ),
        parse_mypy,
        runs_repo_code=True,  # mypy plugins named in repo config are imported
        version_argv=("{python}", "-m", "mypy", "--version"),
        description="type check",
    ),
    "pytest": ToolSpec(
        "pytest",
        (
            Step(
                (
                    "{python}",
                    "-m",
                    "coverage",
                    "run",
                    "--data-file",
                    "{out}/.coverage",
                    "-m",
                    "pytest",
                    "-q",
                    "-p",
                    "no:cacheprovider",
                    "--junitxml",
                    "{out}/junit.xml",
                )
            ),
            Step(
                (
                    "{python}",
                    "-m",
                    "coverage",
                    "json",
                    "--data-file",
                    "{out}/.coverage",
                    "-o",
                    "{out}/coverage.json",
                    "--ignore-errors",
                )
            ),
        ),
        parse_junit,
        runs_repo_code=True,
        version_argv=("{python}", "-m", "pytest", "--version"),
        description="test suite with line coverage (runs repository code)",
    ),
}
DEFAULT_TOOLS = ("ruff", "bandit", "pytest")


def resolve(names: list[str]) -> list[ToolSpec]:
    unknown = [n for n in names if n not in REGISTRY]
    if unknown:
        raise UnknownTool(f"unknown tool(s): {', '.join(unknown)}; known: {', '.join(REGISTRY)}")
    return [REGISTRY[n] for n in dict.fromkeys(names)]


def render(argv: tuple[str, ...], python: str, out: str) -> list[str]:
    return [a.replace("{python}", python).replace("{out}", out) for a in argv]


@dataclass
class ToolOutcome:
    tool: str
    version: str | None
    argv: list[list[str]]
    status: str  # ok | findings | failed | timeout | skipped
    exit_code: int | None
    duration_ms: int
    stdout_tail: str = ""
    stderr_tail: str = ""
    skip_reason: str | None = None
    sandbox: str | None = None
    findings: list[Finding] = field(default_factory=list)
    coverage: dict[str, dict[str, Any]] = field(default_factory=dict)


_PYTHON_EXE = re.compile(r"^(?:.*[\\/])?python(?:\d+(?:\.\d+)?)?(?:\.exe)?$", re.IGNORECASE)
_OUT_DIR = re.compile(r"^.*?revagent-out-[^\\/]+")


def display_argv(argv: list[list[str]]) -> list[list[str]]:
    """Commands as stored and shown: no local interpreter paths or temp directories."""
    out = []
    for cmd in argv:
        shown = []
        for tok in cmd:
            if _PYTHON_EXE.match(tok):
                tok = "python"
            tok = _OUT_DIR.sub("$OUT", tok)
            shown.append(tok)
        out.append(shown)
    return out
