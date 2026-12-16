"""HTTP API (single tenant, bearer token). Scans run in the background; nothing here writes to a
repository."""

from __future__ import annotations

import json
import secrets
import threading
import time
from collections import deque
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import (
    BackgroundTasks,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Request,
    Response,
    UploadFile,
)
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from revagent import __version__
from revagent.config import Settings, get_settings
from revagent.db import AuditEvent, ScanJob, audit, get_maker
from revagent.github import GitHubClient, comment_body, confirm_token, verify_signature
from revagent.migrate import upgrade
from revagent.report import RENDERERS
from revagent.sandbox import DockerSandbox
from revagent.store import (
    NotFound,
    apply_baseline,
    create_job,
    decide,
    delete_scan,
    list_scans,
    save_scan,
    scan_document,
)

MEDIA = {
    "md": "text/markdown; charset=utf-8",
    "html": "text/html; charset=utf-8",
    "json": "application/json",
    "sarif": "application/sarif+json",
}


def settings_dep() -> Settings:
    return get_settings()


SettingsDep = Annotated[Settings, Depends(settings_dep)]


def db_dep(settings: SettingsDep) -> Iterator[Session]:
    with get_maker(settings.revagent_db_url)() as db:
        yield db


DB = Annotated[Session, Depends(db_dep)]


def require_token(
    settings: SettingsDep, authorization: Annotated[str | None, Header()] = None
) -> str:
    if settings.api_token is None:
        raise HTTPException(503, "API_TOKEN is not configured; the API is disabled")
    expected = f"Bearer {settings.api_token.get_secret_value()}"
    if not authorization or not secrets.compare_digest(authorization, expected):
        raise HTTPException(
            401, "missing or invalid bearer token", headers={"WWW-Authenticate": "Bearer"}
        )
    return "api"


Actor = Annotated[str, Depends(require_token)]


class RateLimiter:
    def __init__(self) -> None:
        self._hits: deque[float] = deque()
        self._lock = threading.Lock()

    def check(self, per_hour: int) -> None:
        now = time.monotonic()
        with self._lock:
            while self._hits and now - self._hits[0] > 3600:
                self._hits.popleft()
            if len(self._hits) >= per_hour:
                raise HTTPException(
                    429, "scan rate limit reached; try again later", headers={"Retry-After": "60"}
                )
            self._hits.append(now)


limiter = RateLimiter()


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    upgrade(get_settings().revagent_db_url)
    yield


app = FastAPI(
    title="revagent",
    version=__version__,
    lifespan=lifespan,
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
    redoc_url=None,
)
v1 = "/api/v1"


@app.exception_handler(NotFound)
async def _not_found(_: Request, exc: NotFound) -> JSONResponse:
    return JSONResponse({"detail": f"{exc} not found"}, status_code=404)


# --- health -------------------------------------------------------------------------------------


@app.get(f"{v1}/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.get(f"{v1}/ready")
def ready(db: DB, settings: SettingsDep) -> dict[str, Any]:
    db.execute(select(1))
    return {
        "status": "ready",
        "database": "ok",
        "docker_sandbox": DockerSandbox.available(),
        "ai_provider": settings.ai_provider,
        "github_integration": settings.github_integration_enabled,
    }


# --- scans --------------------------------------------------------------------------------------


class ScanBody(BaseModel):
    repo_path: str
    base_ref: str | None = Field(default=None, max_length=200)
    tools: list[str] | None = None
    ai: Literal["off", "mock", "anthropic"] | None = None


def _allowed_repo(path: str, settings: Settings) -> Path:
    if not settings.allowed_repo_roots:
        raise HTTPException(400, "repo_path scans are disabled (ALLOWED_REPO_ROOTS is empty)")
    p = Path(path).resolve()
    for root in settings.allowed_repo_roots:
        if p.is_relative_to(root.resolve()) and p.is_dir():
            return p
    raise HTTPException(400, "repo_path must be an existing directory under ALLOWED_REPO_ROOTS")


def _run_job(job_id: int, url: str, req_kwargs: dict[str, Any], settings: Settings) -> None:
    from revagent.scanner import ScanRequest, run_scan

    maker = get_maker(url)
    with maker() as db:
        job = db.get(ScanJob, job_id)
        if job is None:
            return
        job.status = "running"
        db.commit()
        try:
            req = ScanRequest(**req_kwargs)
            reviewer = None
            if req.ai != "off":
                from revagent.ai import make_reviewer

                reviewer = make_reviewer(req.ai, settings)
            result = run_scan(req, settings, ai_review=reviewer)
            save_scan(db, result, actor="api", job=job)
            db.commit()
        except Exception as exc:  # noqa: BLE001 - stored on the job, shown to the user
            db.rollback()
            job = db.get(ScanJob, job_id)
            if job is not None:
                job.status = "failed"
                job.error = f"{type(exc).__name__}: {exc}"[:2000]
                db.commit()


@app.post(f"{v1}/scans", status_code=202)
async def create_scan(
    request: Request, background: BackgroundTasks, db: DB, settings: SettingsDep, actor: Actor
) -> dict[str, Any]:
    from revagent.tools import UnknownTool, resolve

    ctype = request.headers.get("content-type", "")
    patch_text: str | None = None
    if ctype.startswith("multipart/form-data"):
        form = await request.form()
        upload = form.get("patch")
        if not isinstance(upload, UploadFile) and not hasattr(upload, "read"):
            raise HTTPException(400, "multipart requests need a 'patch' file")
        raw = await upload.read()  # type: ignore[union-attr]
        if len(raw) > settings.max_diff_bytes:
            raise HTTPException(413, "patch is larger than MAX_DIFF_BYTES")
        patch_text = raw.decode("utf-8", errors="replace")
        body = ScanBody.model_validate(
            {
                "repo_path": str(form.get("repo_path") or ""),
                "tools": json.loads(str(form["tools"])) if form.get("tools") else None,
                "ai": form.get("ai") or None,
            }
        )
    else:
        try:
            body = ScanBody.model_validate(await request.json())
        except ValueError as exc:
            raise HTTPException(422, f"invalid body: {exc}") from exc
    repo = _allowed_repo(body.repo_path, settings) if body.repo_path else None
    if repo is None and patch_text is None:
        raise HTTPException(400, "give repo_path, a patch file, or both")
    try:
        tools = [
            t.name
            for t in resolve(body.tools if body.tools is not None else ["ruff", "bandit", "pytest"])
        ]
    except UnknownTool as exc:
        raise HTTPException(400, str(exc)) from exc
    limiter.check(settings.scans_per_hour)
    mode = "patch" if patch_text is not None else ("diff" if body.base_ref else "full")
    job = create_job(
        db,
        repo.name if repo else "patch",
        "local" if repo else "patch",
        str(repo) if repo else None,
        mode,
    )
    audit(db, actor, "scan.request", "scan", job.id, mode=mode)
    db.commit()
    kwargs = {
        "repo": repo,
        "base_ref": body.base_ref,
        "patch_text": patch_text,
        "tools": tools,
        "ai": body.ai or settings.ai_provider,
        "sandbox": settings.sandbox,
        # the API never runs repository code outside the Docker sandbox
        "allow_unsandboxed": False,
    }
    background.add_task(_run_job, job.id, settings.revagent_db_url, kwargs, settings)
    return {"id": job.id, "status": job.status}


@app.get(f"{v1}/scans")
def get_scans(db: DB, _: Actor, limit: int = 50) -> list[dict[str, Any]]:
    return list_scans(db, max(1, min(limit, 500)))


@app.get(f"{v1}/scans/{{scan_id}}")
def get_scan(scan_id: int, db: DB, _: Actor) -> dict[str, Any]:
    job = db.get(ScanJob, scan_id)
    if job is None:
        raise NotFound("scan")
    if job.status in ("queued", "running", "failed"):
        return {"scan": {"id": job.id, "status": job.status, "mode": job.mode, "error": job.error}}
    return scan_document(db, scan_id)


@app.get(f"{v1}/scans/{{scan_id}}/report")
def get_report(
    scan_id: int, db: DB, _: Actor, format: Literal["md", "html", "json", "sarif"] = "md"
) -> Response:
    doc = scan_document(db, scan_id)
    headers = {
        "Content-Disposition": f'attachment; filename="scan-{scan_id}.{format}"',
        "X-Content-Type-Options": "nosniff",
    }
    if format == "html":
        headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
    return PlainTextResponse(RENDERERS[format](doc), media_type=MEDIA[format], headers=headers)


class BaselineBody(BaseModel):
    baseline_scan_id: int


@app.post(f"{v1}/scans/{{scan_id}}/baseline")
def set_baseline(scan_id: int, body: BaselineBody, db: DB, actor: Actor) -> dict[str, int]:
    try:
        counts = apply_baseline(db, scan_id, body.baseline_scan_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    audit(db, actor, "scan.baseline", "scan", scan_id, baseline=body.baseline_scan_id)
    db.commit()
    return counts


@app.delete(f"{v1}/scans/{{scan_id}}", status_code=204)
def remove_scan(scan_id: int, db: DB, actor: Actor) -> Response:
    delete_scan(db, scan_id, actor=actor)
    db.commit()
    return Response(status_code=204)


class DecisionBody(BaseModel):
    status: Literal["accepted", "dismissed", "edited", "open"]
    note: str | None = Field(default=None, max_length=4000)
    edited_text: str | None = Field(default=None, max_length=20000)


def _decide(db: Session, actor: str, body: DecisionBody, **target: int) -> dict[str, Any]:
    try:
        d = decide(
            db,
            status=body.status,
            note=body.note,
            edited_text=body.edited_text,
            actor=actor,
            **target,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    db.commit()
    return {"id": d.id, "status": d.status, "decided_by": d.decided_by}


@app.post(f"{v1}/findings/{{finding_id}}/decision")
def finding_decision(finding_id: int, body: DecisionBody, db: DB, actor: Actor) -> dict[str, Any]:
    return _decide(db, actor, body, finding_id=finding_id)


@app.post(f"{v1}/suggested-tests/{{test_id}}/decision")
def test_decision(test_id: int, body: DecisionBody, db: DB, actor: Actor) -> dict[str, Any]:
    return _decide(db, actor, body, suggested_test_id=test_id)


@app.get(f"{v1}/audit")
def get_audit(db: DB, _: Actor, limit: int = 100) -> list[dict[str, Any]]:
    rows = db.scalars(
        select(AuditEvent).order_by(AuditEvent.id.desc()).limit(max(1, min(limit, 1000)))
    )
    return [
        {
            "id": e.id,
            "actor": e.actor,
            "action": e.action,
            "entity_type": e.entity_type,
            "entity_id": e.entity_id,
            "details": e.details,
            "created_at": e.created_at.isoformat(),
        }
        for e in rows
    ]


# --- GitHub (optional) --------------------------------------------------------------------------

github_transport: Any = None  # tests inject an httpx.MockTransport; production uses the network


@app.post(f"{v1}/github/webhook", status_code=202)
async def github_webhook(request: Request, db: DB, settings: SettingsDep) -> dict[str, Any]:
    if not settings.github_integration_enabled or settings.github_webhook_secret is None:
        raise HTTPException(404, "GitHub integration is disabled")
    raw = await request.body()
    if not verify_signature(
        settings.github_webhook_secret.get_secret_value(),
        raw,
        request.headers.get("x-hub-signature-256"),
    ):
        raise HTTPException(401, "invalid signature")
    event = request.headers.get("x-github-event", "")
    if event == "ping":
        return {"status": "pong"}
    if event != "pull_request":
        return {"status": "ignored", "event": event[:40]}
    payload = json.loads(raw)
    pr = payload.get("pull_request") or {}
    details = {
        "repo": str((payload.get("repository") or {}).get("full_name", ""))[:200],
        "number": int(pr.get("number") or 0),
        "head_sha": str((pr.get("head") or {}).get("sha", ""))[:64],
        "action": str(payload.get("action", ""))[:40],
    }
    audit(
        db,
        "github",
        "github.review_requested",
        "pull_request",
        details["number"],
        repo=details["repo"],
        head_sha=details["head_sha"],
        pr_action=details["action"],
    )
    db.commit()
    # Nothing is fetched or posted automatically: a person starts the scan and approves comments.
    return {"status": "pending", **details}


class CommentBody(BaseModel):
    repo: str = Field(max_length=201)
    pr_number: int = Field(ge=1)
    confirm_token: str | None = None


@app.post(f"{v1}/scans/{{scan_id}}/github-comment")
def github_comment(
    scan_id: int, body: CommentBody, db: DB, settings: SettingsDep, actor: Actor
) -> dict[str, Any]:
    if not settings.github_integration_enabled or settings.github_token is None:
        raise HTTPException(403, "GitHub integration is disabled or GITHUB_TOKEN is not set")
    text = comment_body(scan_document(db, scan_id))
    key = settings.api_token.get_secret_value() if settings.api_token else ""
    token = confirm_token(key, scan_id, body.repo, body.pr_number, text)
    if body.confirm_token is None:
        return {"status": "preview", "body": text, "confirm_token": token}
    if not secrets.compare_digest(body.confirm_token, token):
        raise HTTPException(409, "the comment changed since the preview; preview it again")
    try:
        url = GitHubClient(
            settings.github_token.get_secret_value(), transport=github_transport
        ).post_issue_comment(body.repo, body.pr_number, text)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    audit(db, actor, "github.comment", "scan", scan_id, repo=body.repo, pr=body.pr_number)
    db.commit()
    return {"status": "posted", "url": url}
