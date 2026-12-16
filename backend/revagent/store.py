"""Persist scans and read them back as a report document (the JSON report schema)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from revagent import REPORT_SCHEMA_VERSION, __version__
from revagent.db import (
    FindingRow,
    Repository,
    ReviewDecision,
    ScanJob,
    ScannedFile,
    SuggestedTest,
    ToolRun,
    audit,
)
from revagent.inspection import LANGUAGES
from revagent.scanner import ScanResult
from revagent.tools import display_argv

DECISIONS = ("accepted", "dismissed", "edited", "open")


class NotFound(LookupError):
    pass


def _repository(db: Session, result: ScanResult) -> Repository:
    kind = "local" if result.repo_location else "patch"
    repo = db.scalar(
        select(Repository).where(
            Repository.kind == kind,
            Repository.location == result.repo_location,
            Repository.name == result.repo_name,
        )
    )
    if repo is None:
        repo = Repository(name=result.repo_name, kind=kind, location=result.repo_location)
        db.add(repo)
        db.flush()
    return repo


def create_job(db: Session, name: str, kind: str, location: str | None, mode: str) -> ScanJob:
    """A queued job (used by the API before the background scan starts)."""
    repo = db.scalar(
        select(Repository).where(
            Repository.kind == kind, Repository.location == location, Repository.name == name
        )
    )
    if repo is None:
        repo = Repository(name=name, kind=kind, location=location)
        db.add(repo)
        db.flush()
    job = ScanJob(repository_id=repo.id, mode=mode, status="queued")
    db.add(job)
    db.flush()
    return job


def save_scan(
    db: Session, result: ScanResult, actor: str = "cli", job: ScanJob | None = None
) -> ScanJob:
    repo = _repository(db, result)
    if job is None:
        job = ScanJob(repository_id=repo.id, mode=result.mode)
        db.add(job)
    job.repository_id = repo.id
    job.mode = result.mode
    job.status = "succeeded"
    job.head_sha, job.base_ref, job.base_sha = result.head_sha, result.base_ref, result.base_sha
    job.patch_sha256 = result.patch_sha256
    job.config = result.config
    job.limits_hit = result.limits_hit
    job.inspection = result.inspection.to_dict()
    job.impact = result.impact
    job.changed_files = result.changed_files
    job.summary = result.summary
    job.provider = result.ai.get("provider")
    job.model = result.ai.get("model")
    job.input_tokens = int(result.ai.get("input_tokens", 0))
    job.output_tokens = int(result.ai.get("output_tokens", 0))
    job.cost_usd = result.ai.get("cost_usd")
    job.ai_dropped = result.ai.get("dropped", {})
    job.duration_ms = result.duration_ms
    job.finished_at = datetime.now(UTC)
    db.flush()

    changed = set(result.changed_files)
    if result.discovery is not None:
        for e in result.discovery.files:
            ext = "." + e.path.rsplit(".", 1)[-1].lower() if "." in e.path else ""
            db.add(
                ScannedFile(
                    scan_id=job.id,
                    path=e.path,
                    language=LANGUAGES.get(ext),
                    size_bytes=e.size,
                    sha256=e.sha256,
                    status="scanned",
                    changed=e.path in changed,
                )
            )
        for s in result.discovery.skipped:
            db.add(
                ScannedFile(
                    scan_id=job.id,
                    path=s.path,
                    status="skipped",
                    skip_reason=s.reason,
                    skip_detail=s.detail[:200] or None,
                )
            )
    for o in result.tool_outcomes:
        db.add(
            ToolRun(
                scan_id=job.id,
                tool=o.tool,
                version=o.version,
                argv=display_argv(o.argv),
                sandbox=o.sandbox,
                exit_code=o.exit_code,
                status=o.status,
                duration_ms=o.duration_ms,
                stdout_tail=o.stdout_tail,
                stderr_tail=o.stderr_tail,
                skip_reason=o.skip_reason,
            )
        )
    for f in result.findings:
        db.add(
            FindingRow(
                scan_id=job.id,
                kind=f.kind,
                rule_id=f.rule_id,
                category=f.category,
                severity=f.severity,
                confidence=f.confidence,
                confirmed=f.confirmed,
                title=f.title[:500],
                path=f.path,
                start_line=f.start_line,
                end_line=f.end_line,
                evidence=f.evidence,
                explanation=f.explanation,
                impact=f.impact,
                reproduction=f.reproduction,
                fingerprint=f.fingerprint,
                tool=f.tool,
                flags=f.flags,
                extra=f.extra,
            )
        )
    for t in result.suggested_tests:
        db.add(
            SuggestedTest(
                scan_id=job.id,
                path=t.get("path"),
                symbol=t.get("symbol"),
                start_line=t.get("start_line"),
                kind=t["kind"],
                title=t["title"],
                rationale=t.get("rationale", ""),
                code=t.get("code", ""),
                language=t.get("language", "python"),
            )
        )
    audit(db, actor, "scan.create", "scan", job.id, mode=result.mode, findings=len(result.findings))
    db.flush()
    return job


# --- baseline -----------------------------------------------------------------------------------


def apply_baseline(db: Session, scan_id: int, baseline_id: int) -> dict[str, int]:
    scan, base = db.get(ScanJob, scan_id), db.get(ScanJob, baseline_id)
    if scan is None or base is None:
        raise NotFound("scan")
    if scan.repository_id != base.repository_id:
        raise ValueError("the baseline must be a scan of the same repository")
    if base.id == scan.id:
        raise ValueError("a scan cannot be its own baseline")
    old = set(db.scalars(select(FindingRow.fingerprint).where(FindingRow.scan_id == base.id)))
    rows = list(db.scalars(select(FindingRow).where(FindingRow.scan_id == scan.id)))
    now_fp = set()
    for r in rows:
        r.baseline_status = "unchanged" if r.fingerprint in old else "new"
        now_fp.add(r.fingerprint)
    scan.baseline_scan_id = base.id
    db.flush()
    counts = {
        "new": sum(1 for r in rows if r.baseline_status == "new"),
        "unchanged": sum(1 for r in rows if r.baseline_status == "unchanged"),
        "fixed": len(old - now_fp),
    }
    return counts


# --- decisions ----------------------------------------------------------------------------------


def decide(
    db: Session,
    *,
    finding_id: int | None = None,
    suggested_test_id: int | None = None,
    status: str,
    note: str | None = None,
    edited_text: str | None = None,
    actor: str = "cli",
) -> ReviewDecision:
    if status not in DECISIONS:
        raise ValueError(f"status must be one of {', '.join(DECISIONS)}")
    if (finding_id is None) == (suggested_test_id is None):
        raise ValueError("give exactly one of finding_id / suggested_test_id")
    if finding_id is not None and db.get(FindingRow, finding_id) is None:
        raise NotFound("finding")
    if suggested_test_id is not None and db.get(SuggestedTest, suggested_test_id) is None:
        raise NotFound("suggested test")
    if status == "edited" and not edited_text:
        raise ValueError("an edited decision needs edited_text")
    d = ReviewDecision(
        finding_id=finding_id,
        suggested_test_id=suggested_test_id,
        status=status,
        note=note,
        edited_text=edited_text,
        decided_by=actor,
    )
    db.add(d)
    audit(
        db,
        actor,
        "decision",
        "finding" if finding_id else "suggested_test",
        finding_id or suggested_test_id,
        status=status,
    )
    db.flush()
    return d


def _latest_decisions(db: Session, column: Any, ids: list[int]) -> dict[int, ReviewDecision]:
    if not ids:
        return {}
    out: dict[int, ReviewDecision] = {}
    for d in db.scalars(select(ReviewDecision).where(column.in_(ids)).order_by(ReviewDecision.id)):
        out[getattr(d, column.key)] = d
    return out


def _decision_dict(d: ReviewDecision | None) -> dict[str, Any]:
    if d is None:
        return {"status": "open", "note": None, "edited_text": None, "decided_by": None}
    return {
        "status": d.status,
        "note": d.note,
        "edited_text": d.edited_text,
        "decided_by": d.decided_by,
        "decided_at": d.created_at.isoformat(),
    }


# --- read back ----------------------------------------------------------------------------------


def scan_document(db: Session, scan_id: int) -> dict[str, Any]:
    scan = db.get(ScanJob, scan_id)
    if scan is None:
        raise NotFound("scan")
    repo = db.get(Repository, scan.repository_id)
    assert repo is not None
    findings = list(
        db.scalars(select(FindingRow).where(FindingRow.scan_id == scan.id).order_by(FindingRow.id))
    )
    tests = list(
        db.scalars(
            select(SuggestedTest).where(SuggestedTest.scan_id == scan.id).order_by(SuggestedTest.id)
        )
    )
    fdec = _latest_decisions(db, ReviewDecision.finding_id, [f.id for f in findings])
    tdec = _latest_decisions(db, ReviewDecision.suggested_test_id, [t.id for t in tests])
    tools = list(db.scalars(select(ToolRun).where(ToolRun.scan_id == scan.id).order_by(ToolRun.id)))
    files = list(db.scalars(select(ScannedFile).where(ScannedFile.scan_id == scan.id)))
    fixed: list[str] = []
    if scan.baseline_scan_id:
        now_fp = {f.fingerprint for f in findings}
        fixed = sorted(
            {
                f"{r.rule_id} {r.path or ''}:{r.start_line or ''}"
                for r in db.scalars(
                    select(FindingRow).where(FindingRow.scan_id == scan.baseline_scan_id)
                )
                if r.fingerprint not in now_fp
            }
        )
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "generator": {"name": "revagent", "version": __version__},
        "scan": {
            "id": scan.id,
            "status": scan.status,
            "mode": scan.mode,
            "repository": {"name": repo.name, "kind": repo.kind, "location": repo.location},
            "head_sha": scan.head_sha,
            "base_ref": scan.base_ref,
            "base_sha": scan.base_sha,
            "patch_sha256": scan.patch_sha256,
            "config": scan.config,
            "limits_hit": scan.limits_hit,
            "inspection": scan.inspection,
            "impact": scan.impact,
            "changed_files": scan.changed_files,
            "summary": scan.summary,
            "provider": scan.provider,
            "model": scan.model,
            "input_tokens": scan.input_tokens,
            "output_tokens": scan.output_tokens,
            "cost_usd": scan.cost_usd,
            "ai_dropped": scan.ai_dropped,
            "baseline_scan_id": scan.baseline_scan_id,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
            "duration_ms": scan.duration_ms,
            "error": scan.error,
        },
        "files": {
            "scanned": sum(1 for f in files if f.status == "scanned"),
            "skipped": [
                {"path": f.path, "reason": f.skip_reason, "detail": f.skip_detail}
                for f in sorted(files, key=lambda x: x.path)
                if f.status == "skipped"
            ],
        },
        "tool_runs": [
            {
                "tool": t.tool,
                "version": t.version,
                "argv": t.argv,
                "sandbox": t.sandbox,
                "status": t.status,
                "exit_code": t.exit_code,
                "duration_ms": t.duration_ms,
                "skip_reason": t.skip_reason,
                "stderr_tail": t.stderr_tail,
            }
            for t in tools
        ],
        "findings": [
            {
                "id": f.id,
                "kind": f.kind,
                "rule_id": f.rule_id,
                "category": f.category,
                "severity": f.severity,
                "confidence": f.confidence,
                "confirmed": f.confirmed,
                "title": f.title,
                "location": {
                    "path": f.path,
                    "start_line": f.start_line,
                    "end_line": f.end_line,
                    "scope": "line"
                    if f.path and f.start_line
                    else ("file" if f.path else "repository"),
                },
                "evidence": f.evidence,
                "explanation": f.explanation,
                "impact": f.impact,
                "reproduction": f.reproduction,
                "fingerprint": f.fingerprint,
                "tool": f.tool,
                "flags": f.flags,
                "extra": f.extra,
                "baseline_status": f.baseline_status,
                "decision": _decision_dict(fdec.get(f.id)),
            }
            for f in findings
        ],
        "fixed_since_baseline": fixed,
        "suggested_tests": [
            {
                "id": t.id,
                "target": {"path": t.path, "symbol": t.symbol, "start_line": t.start_line},
                "kind": t.kind,
                "title": t.title,
                "rationale": t.rationale,
                "code": t.code,
                "language": t.language,
                "label": "SUGGESTION - not run",
                "decision": _decision_dict(tdec.get(t.id)),
            }
            for t in tests
        ],
    }


def list_scans(db: Session, limit: int = 50) -> list[dict[str, Any]]:
    out = []
    for s in db.scalars(select(ScanJob).order_by(ScanJob.id.desc()).limit(limit)):
        repo = db.get(Repository, s.repository_id)
        kinds: dict[str, int] = {}
        for k in db.scalars(select(FindingRow.kind).where(FindingRow.scan_id == s.id)):
            kinds[k] = kinds.get(k, 0) + 1
        out.append(
            {
                "id": s.id,
                "repository": repo.name if repo else None,
                "mode": s.mode,
                "status": s.status,
                "head_sha": s.head_sha,
                "patch_sha256": s.patch_sha256,
                "findings": kinds,
                "provider": s.provider,
                "model": s.model,
                "duration_ms": s.duration_ms,
                "input_tokens": s.input_tokens,
                "output_tokens": s.output_tokens,
                "started_at": s.started_at.isoformat() if s.started_at else None,
            }
        )
    return out


def delete_scan(db: Session, scan_id: int, actor: str = "cli") -> None:
    scan = db.get(ScanJob, scan_id)
    if scan is None:
        raise NotFound("scan")
    for model in (ScannedFile, ToolRun, SuggestedTest):
        db.execute(delete(model).where(model.scan_id == scan_id))
    fids = list(db.scalars(select(FindingRow.id).where(FindingRow.scan_id == scan_id)))
    if fids:
        db.execute(delete(ReviewDecision).where(ReviewDecision.finding_id.in_(fids)))
    db.execute(delete(FindingRow).where(FindingRow.scan_id == scan_id))
    for other in db.scalars(select(ScanJob).where(ScanJob.baseline_scan_id == scan_id)):
        other.baseline_scan_id = None
    db.delete(scan)
    audit(db, actor, "scan.delete", "scan", scan_id)
    db.flush()


def purge(db: Session, days: int, actor: str = "cli") -> int:
    cutoff = datetime.now(UTC) - timedelta(days=days)
    ids = []
    for s in db.scalars(select(ScanJob)):
        started = s.started_at if s.started_at.tzinfo else s.started_at.replace(tzinfo=UTC)
        if started < cutoff:
            ids.append(s.id)
    for sid in ids:
        delete_scan(db, sid, actor)
    audit(db, actor, "retention.purge", "scan", None, deleted=len(ids), days=days)
    db.flush()
    return len(ids)
