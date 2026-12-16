from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path
from typing import Any

import pytest
from conftest import SAMPLES, SHOPCART, docker_available

from revagent.config import Settings
from revagent.scanner import ScanInputError, ScanRequest, ScanResult, run_scan

PATCH = (SAMPLES / "shopcart-gift-card.patch").read_text("utf-8")


def _tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts and ".pytest_cache" not in p.parts:
            h.update(p.relative_to(root).as_posix().encode() + p.read_bytes())
    return h.hexdigest()


def _scan(**kw: Any) -> ScanResult:
    kw.setdefault("sandbox", "local")
    return run_scan(ScanRequest(**kw), Settings())


@pytest.fixture(scope="module")
def full_scan() -> ScanResult:
    return _scan(repo=SHOPCART, tools=["ruff", "bandit", "pytest"], allow_unsandboxed=True)


def test_full_scan_finds_every_seeded_issue(
    full_scan: ScanResult, answer_key: dict[str, Any]
) -> None:
    got = {(f.rule_id, f.path, f.start_line): f for f in full_scan.findings}
    for exp in answer_key["tool_findings_required"]:
        f = got.get((exp["rule_id"], exp["path"], exp["line"]))
        assert f is not None, exp
        assert f.confirmed == exp.get("confirmed", False)
    allowed = {
        (e["rule_id"], e["path"], e["line"])
        for e in answer_key["tool_findings_required"] + answer_key["tool_findings_allowed"]
    }
    tool_found = {k for k, f in got.items() if f.kind == "tool"}
    assert tool_found <= allowed, tool_found - allowed  # no unexpected tool finding


def test_clean_files_have_no_findings(full_scan: ScanResult, answer_key: dict[str, Any]) -> None:
    paths = {f.path for f in full_scan.findings}
    assert not paths & set(answer_key["clean_files"])


def test_static_rules_defer_to_equivalent_tool_findings(full_scan: ScanResult) -> None:
    assert not [f for f in full_scan.findings if f.kind == "static_rule"]
    b602 = next(f for f in full_scan.findings if f.rule_id == "bandit:B602")
    assert b602.extra["also_matched_rules"] == ["RA003"]


def test_only_test_failures_are_confirmed(full_scan: ScanResult) -> None:
    confirmed = [f for f in full_scan.findings if f.confirmed]
    assert [f.rule_id for f in confirmed] == ["pytest:failure"]
    assert confirmed[0].extra["likely_cause"].startswith("assertion failed")
    assert "test_pricing.py::test_coupon_can_only_be_used_once" in confirmed[0].reproduction


def test_tool_runs_record_versions_and_exact_argv(full_scan: ScanResult) -> None:
    by_tool = {o.tool: o for o in full_scan.tool_outcomes}
    assert set(by_tool) == {"ruff", "bandit", "pytest"}
    for o in by_tool.values():
        assert o.version and o.argv and o.sandbox == "local"
    assert by_tool["ruff"].argv[0][1:4] == ["-m", "ruff", "check"]
    assert full_scan.config["ruleset_version"] == "1"


def test_scan_never_modifies_the_repository(shopcart_copy: Path) -> None:
    before = _tree_hash(shopcart_copy)
    _scan(
        repo=shopcart_copy,
        tools=["ruff", "bandit", "pytest"],
        allow_unsandboxed=True,
        patch_text=PATCH,
    )
    assert _tree_hash(shopcart_copy) == before


def test_repository_code_is_not_run_outside_a_sandbox_without_consent() -> None:
    r = _scan(repo=SHOPCART, tools=["ruff", "pytest"])
    by_tool = {o.tool: o for o in r.tool_outcomes}
    assert by_tool["ruff"].status == "findings"
    assert by_tool["pytest"].status == "skipped"
    assert "Docker sandbox or --allow-unsandboxed" in (by_tool["pytest"].skip_reason or "")


def test_patch_applied_to_a_copy_reports_the_change(answer_key: dict[str, Any]) -> None:
    r = _scan(repo=SHOPCART, patch_text=PATCH, tools=["pytest"], allow_unsandboxed=True)
    assert r.mode == "patch" and r.patch_sha256 and len(r.patch_sha256) == 64
    got = {(f.rule_id, f.path, f.start_line) for f in r.findings}
    for exp in answer_key["patch"]["required"]:
        assert (exp["rule_id"], exp["path"], exp["line"]) in got, exp
    ra004 = next(f for f in r.findings if f.rule_id == "RA004")
    assert "in_change" in ra004.flags
    cov = next(f for f in r.findings if f.kind == "coverage")
    assert (cov.start_line, cov.end_line) == (48, 50)
    # Findings outside changed files are dropped; the existing failing test is still reported.
    assert {f.path for f in r.findings} <= {"shopcart/pricing.py", "tests/test_pricing.py"}
    assert any(f.rule_id == "pytest:failure" for f in r.findings)
    assert r.impact["related_tests"] == ["tests/test_pricing.py"]


def test_patch_only_scan_needs_no_repository() -> None:
    r = _scan(patch_text=PATCH, tools=["ruff"])
    assert r.repo_location is None and r.head_sha is None
    assert r.tool_outcomes[0].status == "skipped"
    assert "RA011" not in {f.rule_id for f in r.findings}
    assert r.inspection.primary_language == "Python"


def test_diff_mode_against_a_git_base(shopcart_copy: Path) -> None:
    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=shopcart_copy, check=True, capture_output=True)

    git("init", "-q", "-b", "main")
    git("-c", "user.email=t@example.invalid", "-c", "user.name=t", "add", "-A")
    git("-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit", "-qm", "base")
    git("apply", str(SAMPLES / "shopcart-gift-card.patch"))
    git("-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit", "-qam", "gift")
    r = _scan(repo=shopcart_copy, base_ref="main~1", tools=["ruff"])
    assert r.mode == "diff" and r.head_sha and r.base_sha and r.head_sha != r.base_sha
    assert set(r.changed_files) == {"shopcart/pricing.py", "tests/test_pricing.py"}
    flags = {f.rule_id: f.flags for f in r.findings}
    assert "in_change" in flags["RA004"]
    assert "pre_existing" in flags["ruff:B006"]


@pytest.mark.parametrize(
    "req",
    [
        ScanRequest(),
        ScanRequest(repo=SHOPCART, tools=["curl"]),
        ScanRequest(repo=SHOPCART, base_ref="--output=/tmp/x"),
        ScanRequest(
            patch_text="--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n"
        ),
    ],
)
def test_bad_inputs_are_refused(req: ScanRequest) -> None:
    with pytest.raises((ScanInputError, ValueError)):
        run_scan(req, Settings())


@pytest.mark.docker
@pytest.mark.skipif(not docker_available(), reason="Docker is not available")
def test_full_scan_in_the_docker_sandbox_runs_the_test_suite() -> None:
    """Regression: the temp copy must be readable by the container user (it was 0700)."""
    r = run_scan(ScanRequest(repo=SHOPCART, sandbox="docker"), Settings(_env_file=None))  # type: ignore[call-arg]
    assert {o.tool: o.sandbox for o in r.tool_outcomes}["pytest"] == "docker"
    failing = [f for f in r.findings if f.confirmed]
    assert [(f.path, f.start_line) for f in failing] == [("tests/test_pricing.py", 16)]
    assert {"ruff:B006", "bandit:B608"} <= {f.rule_id for f in r.findings}
