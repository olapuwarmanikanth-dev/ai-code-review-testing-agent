"""Scan orchestration. Pure: returns a ScanResult; persistence lives in revagent.store.

Modes:
* full  — a repository at HEAD (or a plain directory)
* diff  — a repository plus `base_ref`: findings are focused on the changed files
* patch — a unified diff, optionally applied to a temporary copy of a repository
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from revagent import RULESET_VERSION, __version__
from revagent.config import Settings
from revagent.diff import Diff, DiffError, parse_diff
from revagent.discovery import Discovery, Limits, discover, read_text, safe_relpath
from revagent.findings import Finding, sort_key
from revagent.impact import impacted
from revagent.inspection import Inspection, inspect_repo
from revagent.rules import scan_file
from revagent.sandbox import DockerSandbox, LocalSandbox, Resources, make_sandbox
from revagent.tools import DEFAULT_TOOLS, ToolOutcome, ToolSpec, read_coverage, render, resolve


class ScanInputError(ValueError):
    pass


@dataclass
class ScanRequest:
    repo: Path | None = None
    base_ref: str | None = None
    patch_text: str | None = None
    tools: list[str] = field(default_factory=lambda: list(DEFAULT_TOOLS))
    ai: str = "off"  # off | mock | anthropic
    sandbox: str = "auto"
    allow_unsandboxed: bool = False


@dataclass
class ScanResult:
    mode: str
    repo_name: str
    repo_location: str | None
    head_sha: str | None
    base_ref: str | None
    base_sha: str | None
    patch_sha256: str | None
    discovery: Discovery | None
    inspection: Inspection
    diff: Diff | None
    changed_files: list[str]
    impact: dict[str, Any]
    tool_outcomes: list[ToolOutcome]
    findings: list[Finding]
    limits_hit: list[str]
    config: dict[str, Any]
    duration_ms: int
    ai: dict[str, Any] = field(default_factory=dict)
    suggested_tests: list[dict[str, Any]] = field(default_factory=list)
    summary: str | None = None


# --- git (fixed argv only) ----------------------------------------------------------------------


def _git(repo: Path, *args: str) -> str:
    try:
        r = subprocess.run(  # noqa: S603 - fixed argv, refs validated by the caller
            ["git", "-C", str(repo), *args],  # noqa: S607
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ScanInputError(f"git failed: {exc}") from exc
    if r.returncode != 0:
        raise ScanInputError(f"git {args[0]} failed: {r.stderr.strip()[:300]}")
    return r.stdout


def _valid_ref(ref: str) -> bool:
    return bool(ref) and not ref.startswith("-") and all(c.isalnum() or c in "._/-~^@" for c in ref)


def head_sha(repo: Path) -> str | None:
    if not (repo / ".git").exists():
        return None
    try:
        return _git(repo, "rev-parse", "HEAD").strip() or None
    except ScanInputError:
        return None


# --- scan ---------------------------------------------------------------------------------------


def run_scan(
    req: ScanRequest,
    settings: Settings,
    ai_review: Callable[[ScanResult, Path | None], None] | None = None,
) -> ScanResult:
    started = time.monotonic()
    limits = Limits(
        settings.max_file_bytes,
        settings.max_files,
        settings.max_total_bytes,
        settings.scan_time_budget_s,
    )
    if req.repo is None and req.patch_text is None:
        raise ScanInputError("give a repository path, a patch, or both")
    tools = resolve(req.tools)  # rejects unknown names before anything runs

    diff: Diff | None = None
    base_sha = None
    if req.patch_text is not None:
        try:
            diff = parse_diff(req.patch_text, max_bytes=settings.max_diff_bytes)
        except DiffError as exc:
            raise ScanInputError(str(exc)) from exc
        for f in diff.files:
            if safe_relpath(Path("."), f.path) is None:
                raise ScanInputError(f"unsafe path in patch: {f.path!r}")
    repo = req.repo.resolve() if req.repo else None
    if repo is not None and not repo.is_dir():
        raise ScanInputError(f"not a directory: {repo}")
    if repo is not None and req.base_ref:
        if not _valid_ref(req.base_ref):
            raise ScanInputError(f"invalid base ref: {req.base_ref!r}")
        base_sha = _git(repo, "rev-parse", "--verify", f"{req.base_ref}^{{commit}}").strip()
        diff_text = _git(
            repo, "diff", "--no-color", "--no-ext-diff", "--unified=3", f"{base_sha}...HEAD", "--"
        )
        diff = parse_diff(diff_text, max_bytes=settings.max_diff_bytes)

    mode = "patch" if req.patch_text is not None else ("diff" if req.base_ref else "full")
    workdir: Path | None = None
    cleanup: list[Path] = []
    try:
        disc: Discovery | None = None
        if repo is not None:
            disc = discover(repo, limits)
            if req.patch_text is not None:
                # Apply the patch to a copy of the discovered files; the original is never touched.
                workdir = LocalSandbox().prepare(repo, [f.path for f in disc.files])
                cleanup.append(workdir)
                _apply_patch(workdir, req.patch_text)
                disc = discover(workdir, limits)
        inspection = inspect_repo(disc) if disc else _inspect_patch(diff)
        changed = [f.path for f in diff.files if f.new_path] if diff else []
        root_for_text = workdir or repo

        findings: list[Finding] = []
        findings += _static_rules(disc, root_for_text, diff, mode)
        outcomes: list[ToolOutcome] = []
        coverage: dict[str, dict[str, Any]] = {}
        if disc is not None and root_for_text is not None:
            outcomes, coverage = _run_tools(tools, disc, root_for_text, req, settings)
            for o in outcomes:
                findings += o.findings
        elif tools:
            outcomes = [
                ToolOutcome(
                    t.name,
                    None,
                    [],
                    "skipped",
                    None,
                    0,
                    skip_reason="patch only: no repository to run tools in",
                )
                for t in tools
            ]
        if diff is not None:
            findings = _focus_on_change(findings, diff)
            findings += _coverage_findings(diff, coverage, root_for_text)
        findings = _dedupe(findings)
        imp = impacted(disc, root_for_text, changed) if disc and root_for_text and changed else {}

        result = ScanResult(
            mode=mode,
            repo_name=(repo.name if repo else "patch"),
            repo_location=str(repo) if repo else None,
            head_sha=head_sha(repo) if repo else None,
            base_ref=req.base_ref,
            base_sha=base_sha,
            patch_sha256=diff.sha256 if (diff and req.patch_text is not None) else None,
            discovery=disc,
            inspection=inspection,
            diff=diff,
            changed_files=changed,
            impact=imp,
            tool_outcomes=outcomes,
            findings=findings,
            limits_hit=list(disc.limits_hit) if disc else [],
            config={
                "revagent_version": __version__,
                "ruleset_version": RULESET_VERSION,
                "tools": [t.name for t in tools],
                "ai": req.ai,
                "sandbox": outcomes[0].sandbox if outcomes and outcomes[0].sandbox else req.sandbox,
                "allow_unsandboxed": req.allow_unsandboxed,
                "limits": limits.__dict__,
            },
            duration_ms=0,
        )
        if ai_review is not None and req.ai != "off":
            ai_review(result, root_for_text)
        result.findings.sort(key=sort_key)
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result
    finally:
        for p in cleanup:
            shutil.rmtree(p, ignore_errors=True)


def _apply_patch(workdir: Path, patch_text: str) -> None:
    patch_file = workdir.parent / f"{workdir.name}.patch"
    patch_file.write_text(patch_text, encoding="utf-8", newline="\n")
    try:
        for args in (("apply", "--check"), ("apply",)):
            r = subprocess.run(  # noqa: S603 - fixed argv
                ["git", *args, "--whitespace=nowarn", str(patch_file)],  # noqa: S607
                cwd=workdir,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            if r.returncode != 0:
                raise ScanInputError(f"patch does not apply: {r.stderr.strip()[:300]}")
    finally:
        patch_file.unlink(missing_ok=True)


def _inspect_patch(diff: Diff | None) -> Inspection:
    from revagent.discovery import FileEntry

    disc = Discovery(root=Path("."))
    for f in diff.files if diff else []:
        if f.new_path:
            disc.files.append(FileEntry(f.new_path, 0, ""))
    return inspect_repo(disc, read_files=False)


def _static_rules(
    disc: Discovery | None, root: Path | None, diff: Diff | None, mode: str
) -> list[Finding]:
    out: list[Finding] = []
    if disc is not None and root is not None:
        targets = [f.path for f in disc.files]
        if diff is not None:
            changed = {f.path for f in diff.files}
            targets = [p for p in targets if p in changed]
        for p in targets:
            out += scan_file(p, read_text(root, p))
    elif diff is not None:  # patch only: new files are complete, others only their added lines
        for f in diff.files:
            if not f.new_path or f.binary:
                continue
            if f.status == "added":
                text = "\n".join(f.added[n] for n in sorted(f.added))
                out += scan_file(f.new_path, text)
            else:
                for no, line in sorted(f.added.items()):
                    for x in scan_file(f.new_path, line):
                        if x.rule_id == "RA011":
                            x.start_line = x.end_line = no
                            out.append(x)
    return out


def _run_tools(
    tools: list[ToolSpec], disc: Discovery, root: Path, req: ScanRequest, settings: Settings
) -> tuple[list[ToolOutcome], dict[str, dict[str, Any]]]:
    res = Resources(
        settings.tool_timeout_s,
        settings.sandbox_memory_mb,
        settings.sandbox_cpus,
        settings.sandbox_pids,
    )
    sandbox = make_sandbox(
        req.sandbox if req.sandbox != "auto" else settings.sandbox, settings.sandbox_image, res
    )
    has_python = any(p.endswith(".py") for p in disc.paths)
    outcomes: list[ToolOutcome] = []
    coverage: dict[str, dict[str, Any]] = {}
    workdir = sandbox.prepare(root, [f.path for f in disc.files])
    try:
        for spec in tools:
            if spec.needs_language == "Python" and not has_python:
                outcomes.append(
                    ToolOutcome(
                        spec.name,
                        None,
                        [],
                        "skipped",
                        None,
                        0,
                        skip_reason="no Python files",
                        sandbox=sandbox.name,
                    )
                )
                continue
            if spec.runs_repo_code and not sandbox.isolated and not req.allow_unsandboxed:
                outcomes.append(
                    ToolOutcome(
                        spec.name,
                        None,
                        [],
                        "skipped",
                        None,
                        0,
                        sandbox=sandbox.name,
                        skip_reason="runs repository code: needs the Docker sandbox or "
                        "--allow-unsandboxed",
                    )
                )
                continue
            outcomes.append(_run_one(spec, sandbox, workdir, coverage))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return outcomes, coverage


def _run_one(
    spec: ToolSpec,
    sandbox: LocalSandbox | DockerSandbox,
    workdir: Path,
    coverage: dict[str, dict[str, Any]],
) -> ToolOutcome:
    out_dir = Path(tempfile.mkdtemp(prefix=f"revagent-out-{spec.name}-"))
    out_arg = "/out" if isinstance(sandbox, DockerSandbox) else str(out_dir)
    try:
        ver = sandbox.run(render(spec.version_argv, sandbox.python, out_arg), workdir, out_dir)
        version = _version(ver.stdout or ver.stderr) if ver.exit_code == 0 else None
        argvs: list[list[str]] = []
        total_ms = 0
        runs = []
        for step in spec.steps:
            argv = render(step.argv, sandbox.python, out_arg)
            argvs.append(argv)
            run = sandbox.run(argv, workdir, out_dir)
            runs.append(run)
            total_ms += run.duration_ms
            if run.timed_out:
                return ToolOutcome(
                    spec.name,
                    version,
                    argvs,
                    "timeout",
                    None,
                    total_ms,
                    run.stdout_tail,
                    run.stderr_tail,
                    sandbox=sandbox.name,
                )
        first_stdout = runs[0].stdout
        last = runs[0]  # the main step decides the status; later steps only export data
        try:
            findings = spec.parser(first_stdout, out_dir, workdir)
        except Exception as exc:  # a parser bug must not lose the other tools' results
            return ToolOutcome(
                spec.name,
                version,
                argvs,
                "failed",
                last.exit_code,
                total_ms,
                last.stdout_tail,
                f"parse error: {type(exc).__name__}: {exc}",
                sandbox=sandbox.name,
            )
        if spec.name == "pytest":
            coverage.update(read_coverage(out_dir, workdir))
        ok_codes = {0, 1} if spec.name in ("pytest", "ruff-format") else {0}
        status = "findings" if findings else ("ok" if last.exit_code in ok_codes else "failed")
        if spec.name == "pytest" and last.exit_code not in (0, 1) and not findings:
            status = "failed"
        return ToolOutcome(
            spec.name,
            version,
            argvs,
            status,
            last.exit_code,
            total_ms,
            last.stdout_tail,
            last.stderr_tail,
            sandbox=sandbox.name,
            findings=findings,
            coverage=dict(coverage) if spec.name == "pytest" else {},
        )
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def _focus_on_change(findings: list[Finding], diff: Diff) -> list[Finding]:
    """Diff mode: keep findings in changed files (test failures are always kept)."""
    files = diff.by_path()
    kept = []
    for f in findings:
        if f.category == "test-failure" or f.path is None:
            kept.append(f)
            continue
        fd = files.get(f.path)
        if fd is None:
            continue
        if f.start_line and f.start_line in fd.added:
            f.flags.append("in_change")
        elif f.start_line and f.start_line in fd.context_lines():
            f.flags.append("near_change")
        else:
            f.flags.append("pre_existing")
        kept.append(f)
    return kept


def _coverage_findings(
    diff: Diff, coverage: dict[str, dict[str, Any]], root: Path | None
) -> list[Finding]:
    out: list[Finding] = []
    for fd in diff.files:
        cov = coverage.get(fd.path)
        if not cov or not fd.added:
            continue
        missing = sorted(n for n in fd.added if n in cov["missing"])
        for start, end in _ranges(missing):
            text = "\n".join(fd.added[n] for n in range(start, end + 1) if n in fd.added)
            out.append(
                Finding(
                    kind="coverage",
                    rule_id="coverage:changed-lines-not-run",
                    category="coverage",
                    severity="low",
                    confidence="high",
                    title=f"Changed lines {start}-{end} are not executed by the test suite"
                    if end > start
                    else f"Changed line {start} is not executed by the test suite",
                    path=fd.path,
                    start_line=start,
                    end_line=end,
                    evidence=text,
                    explanation=COVERAGE_NOTE,
                    flags=["in_change"],
                )
            )
    return out


def _version(text: str) -> str | None:
    m = re.search(r"\d+\.\d+(?:\.\d+)?", text)
    return m.group(0) if m else None


COVERAGE_NOTE = (
    "Line coverage from `coverage run -m pytest`: these added lines never ran. Missing coverage is "
    "not a bug, but nothing tests this change."
)


def _ranges(nums: list[int]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for n in nums:
        if out and n == out[-1][1] + 1:
            out[-1] = (out[-1][0], n)
        else:
            out.append((n, n))
    return out


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Drop a static-rule finding when a tool reported the equivalent issue at the same place."""
    tool_hits = {
        (f.rule_id, f.path, line)
        for f in findings
        if f.kind == "tool" and f.start_line
        for line in range(f.start_line, (f.end_line or f.start_line) + 1)
    }
    out = []
    for f in findings:
        if f.kind == "static_rule" and f.start_line:
            eq = f.extra.get("equivalents", [])
            lines = range(f.start_line, (f.end_line or f.start_line) + 1)
            dup = next((e for e in eq for ln in lines if (e, f.path, ln) in tool_hits), None)
            if dup:
                for t in findings:
                    same = t.kind == "tool" and t.rule_id == dup and t.path == f.path
                    also = t.extra.setdefault("also_matched_rules", []) if same else None
                    if also is not None and f.rule_id not in also:
                        also.append(f.rule_id)
                continue
        out.append(f)
    return out
