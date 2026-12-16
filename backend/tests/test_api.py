"""HTTP API, GitHub integration (fake transport) and the no-write guarantee."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import SAMPLES
from fastapi.testclient import TestClient

from revagent import api
from revagent.config import Settings
from revagent.migrate import upgrade

TOKEN = "test-api-token"
SECRET = "test-webhook-secret"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def _tree_hash(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            h.update(p.relative_to(root).as_posix().encode() + p.read_bytes())
    return h.hexdigest()


@pytest.fixture
def make_client(tmp_path: Path, shopcart_copy: Path) -> Iterator[Any]:
    url = f"sqlite:///{(tmp_path / 'api.db').as_posix()}"
    upgrade(url)

    def _make(**overrides: Any) -> TestClient:
        cfg: dict[str, Any] = {
            "revagent_db_url": url,
            "api_token": TOKEN,
            "ai_provider": "mock",
            "mock_ai_script": str(SAMPLES / "shopcart.mock-ai.json"),
            "allowed_repo_roots": [shopcart_copy.parent],
            "sandbox": "local",
        } | overrides
        settings = Settings(_env_file=None, **cfg)  # type: ignore[call-arg]
        api.app.dependency_overrides[api.settings_dep] = lambda: settings
        api.limiter = api.RateLimiter()
        return TestClient(api.app)

    yield _make
    api.app.dependency_overrides.clear()
    api.github_transport = None


def _scan(client: TestClient, repo: Path, **body: Any) -> dict[str, Any]:
    r = client.post(
        "/api/v1/scans", json={"repo_path": str(repo), "tools": []} | body, headers=AUTH
    )
    assert r.status_code == 202, r.text
    doc = client.get(f"/api/v1/scans/{r.json()['id']}", headers=AUTH).json()
    assert doc["scan"]["status"] == "succeeded", doc
    return doc  # type: ignore[no-any-return]


def test_auth_is_required_and_disabled_without_a_token(make_client: Any) -> None:
    c = make_client(api_token=None)
    assert c.get("/api/v1/health").status_code == 200
    assert c.get("/api/v1/scans", headers=AUTH).status_code == 503
    c = make_client()
    assert c.get("/api/v1/scans").status_code == 401
    assert c.get("/api/v1/scans", headers={"Authorization": "Bearer nope"}).status_code == 401
    assert c.get("/api/v1/scans", headers=AUTH).json() == []
    assert c.get("/api/v1/ready").json()["database"] == "ok"


def test_scan_lifecycle_report_decisions_baseline_delete(
    make_client: Any, shopcart_copy: Path
) -> None:
    c = make_client()
    before = _tree_hash(shopcart_copy)
    doc = _scan(c, shopcart_copy)
    sid = doc["scan"]["id"]
    assert {"static_rule", "ai"} <= {f["kind"] for f in doc["findings"]}
    assert _tree_hash(shopcart_copy) == before  # the API never writes to the repository

    for fmt, media in [
        ("md", "text/markdown"),
        ("html", "text/html"),
        ("json", "application/json"),
        ("sarif", "application/sarif+json"),
    ]:
        r = c.get(f"/api/v1/scans/{sid}/report?format={fmt}", headers=AUTH)
        assert r.status_code == 200 and r.headers["content-type"].startswith(media)
    assert (
        "default-src 'none'"
        in c.get(f"/api/v1/scans/{sid}/report?format=html", headers=AUTH).headers[
            "content-security-policy"
        ]
    )
    assert c.get(f"/api/v1/scans/{sid}/report?format=exe", headers=AUTH).status_code == 422

    fid = doc["findings"][0]["id"]
    r = c.post(
        f"/api/v1/findings/{fid}/decision", json={"status": "dismissed", "note": "fp"}, headers=AUTH
    )
    assert r.status_code == 200 and r.json()["status"] == "dismissed"
    assert (
        c.post(
            f"/api/v1/findings/{fid}/decision", json={"status": "edited"}, headers=AUTH
        ).status_code
        == 400
    )
    assert (
        c.post(
            "/api/v1/findings/99999/decision", json={"status": "accepted"}, headers=AUTH
        ).status_code
        == 404
    )
    tid = doc["suggested_tests"][0]["id"]
    assert (
        c.post(
            f"/api/v1/suggested-tests/{tid}/decision",
            json={"status": "edited", "edited_text": "def test_x(): ..."},
            headers=AUTH,
        ).status_code
        == 200
    )

    second = _scan(c, shopcart_copy)["scan"]["id"]
    r = c.post(f"/api/v1/scans/{second}/baseline", json={"baseline_scan_id": sid}, headers=AUTH)
    assert r.json()["new"] == 0 and r.json()["fixed"] == 0

    assert c.delete(f"/api/v1/scans/{sid}", headers=AUTH).status_code == 204
    assert c.get(f"/api/v1/scans/{sid}", headers=AUTH).status_code == 404
    actions = {e["action"] for e in c.get("/api/v1/audit", headers=AUTH).json()}
    assert {"scan.request", "scan.create", "decision", "scan.baseline", "scan.delete"} <= actions


def test_patch_upload_scans_without_a_repository(make_client: Any) -> None:
    c = make_client()
    patch = (SAMPLES / "shopcart-gift-card.patch").read_bytes()
    r = c.post(
        "/api/v1/scans",
        files={"patch": ("change.patch", patch, "text/x-diff")},
        data={"tools": "[]", "ai": "off"},
        headers=AUTH,
    )
    assert r.status_code == 202, r.text
    doc = c.get(f"/api/v1/scans/{r.json()['id']}", headers=AUTH).json()
    assert doc["scan"]["mode"] == "patch" and doc["scan"]["patch_sha256"]
    # without the repository only line-level rules apply to modified files
    assert "shopcart/pricing.py" in doc["scan"]["changed_files"]


def test_patch_upload_with_traversal_fails_the_job(make_client: Any) -> None:
    c = make_client()
    evil = b"--- a/../../x.py\n+++ b/../../x.py\n@@ -0,0 +1 @@\n+print(1)\n"
    r = c.post(
        "/api/v1/scans", files={"patch": ("p.patch", evil)}, data={"tools": "[]"}, headers=AUTH
    )
    doc = c.get(f"/api/v1/scans/{r.json()['id']}", headers=AUTH).json()
    assert doc["scan"]["status"] == "failed" and "unsafe path" in doc["scan"]["error"]


@pytest.mark.parametrize(
    "body",
    [
        {"repo_path": "/"},
        {"repo_path": "{root}/../.."},
        {"repo_path": "{root}/shopcart", "tools": ["sh"]},
        {"repo_path": "{root}/shopcart", "tools": ["ruff", "--fix"]},
        {"repo_path": ""},
    ],
)
def test_scan_requests_are_validated(
    make_client: Any, shopcart_copy: Path, body: dict[str, Any]
) -> None:
    c = make_client()
    body = {
        k: v.replace("{root}", str(shopcart_copy.parent)) if isinstance(v, str) else v
        for k, v in body.items()
    }
    assert c.post("/api/v1/scans", json=body, headers=AUTH).status_code == 400


def test_repo_scans_are_off_without_allowed_roots(make_client: Any, shopcart_copy: Path) -> None:
    c = make_client(allowed_repo_roots=[])
    r = c.post("/api/v1/scans", json={"repo_path": str(shopcart_copy)}, headers=AUTH)
    assert r.status_code == 400 and "ALLOWED_REPO_ROOTS" in r.text


def test_api_never_runs_repository_code_outside_docker(
    make_client: Any, shopcart_copy: Path
) -> None:
    c = make_client()
    doc = _scan(c, shopcart_copy, tools=["pytest"], ai="off")
    run = doc["tool_runs"][0]
    assert run["tool"] == "pytest" and run["status"] == "skipped"


def test_rate_limit(make_client: Any, shopcart_copy: Path) -> None:
    c = make_client(scans_per_hour=2)
    codes = [
        c.post(
            "/api/v1/scans",
            json={"repo_path": str(shopcart_copy), "tools": [], "ai": "off"},
            headers=AUTH,
        ).status_code
        for _ in range(3)
    ]
    assert codes == [202, 202, 429]


# --- GitHub -------------------------------------------------------------------------------------


def _sign(body: bytes) -> str:
    return "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()


def test_webhook_is_off_by_default_and_checks_signatures(make_client: Any) -> None:
    payload = json.dumps(
        {
            "action": "opened",
            "repository": {"full_name": "o/r"},
            "pull_request": {"number": 7, "head": {"sha": "a" * 40}},
        }
    ).encode()
    hdrs = {"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": _sign(payload)}
    assert (
        make_client().post("/api/v1/github/webhook", content=payload, headers=hdrs).status_code
        == 404
    )
    calls: list[httpx.Request] = []
    api.github_transport = httpx.MockTransport(lambda r: calls.append(r) or httpx.Response(500))
    c = make_client(github_integration_enabled=True, github_webhook_secret=SECRET)
    bad = hdrs | {"X-Hub-Signature-256": "sha256=" + "0" * 64}
    assert c.post("/api/v1/github/webhook", content=payload, headers=bad).status_code == 401
    assert (
        c.post(
            "/api/v1/github/webhook", content=payload, headers={"X-GitHub-Event": "pull_request"}
        ).status_code
        == 401
    )
    r = c.post("/api/v1/github/webhook", content=payload, headers=hdrs)
    assert r.status_code == 202 and r.json() == {
        "status": "pending",
        "repo": "o/r",
        "number": 7,
        "head_sha": "a" * 40,
        "action": "opened",
    }
    assert calls == []  # a webhook never triggers a GitHub request or a scan by itself


def test_comment_needs_preview_and_confirmation(make_client: Any, shopcart_copy: Path) -> None:
    posted: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        posted.append(
            {
                "method": request.method,
                "path": request.url.path,
                "auth": request.headers["authorization"],
                "body": json.loads(request.content),
            }
        )
        return httpx.Response(201, json={"html_url": "https://github.com/o/r/pull/7#c1"})

    assert (
        make_client()
        .post("/api/v1/scans/1/github-comment", json={"repo": "o/r", "pr_number": 7}, headers=AUTH)
        .status_code
        == 403
    )
    api.github_transport = httpx.MockTransport(handler)
    c = make_client(github_integration_enabled=True, github_token="ghp_" + "x" * 36)
    sid = _scan(c, shopcart_copy)["scan"]["id"]
    preview = c.post(
        f"/api/v1/scans/{sid}/github-comment", json={"repo": "o/r", "pr_number": 7}, headers=AUTH
    ).json()
    assert preview["status"] == "preview" and posted == []
    assert "AI suggestion(s) are in the full report" in preview["body"]
    assert "apply_coupon never marks" not in preview["body"]  # AI text is never posted
    wrong = c.post(
        f"/api/v1/scans/{sid}/github-comment",
        json={"repo": "o/r", "pr_number": 8, "confirm_token": preview["confirm_token"]},
        headers=AUTH,
    )
    assert wrong.status_code == 409 and posted == []
    ok = c.post(
        f"/api/v1/scans/{sid}/github-comment",
        json={"repo": "o/r", "pr_number": 7, "confirm_token": preview["confirm_token"]},
        headers=AUTH,
    )
    assert ok.json()["status"] == "posted"
    assert posted == [
        {
            "method": "POST",
            "path": "/repos/o/r/issues/7/comments",
            "auth": "Bearer ghp_" + "x" * 36,
            "body": {"body": preview["body"]},
        }
    ]
    audit = c.get("/api/v1/audit", headers=AUTH).text
    assert "ghp_" not in audit and "github.comment" in audit


def test_source_has_no_write_paths() -> None:
    """No code path pushes, merges, approves, sets statuses or edits repository files."""
    src = Path(api.__file__).resolve().parent
    text = "\n".join(p.read_text("utf-8") for p in src.rglob("*.py"))
    forbidden = [
        r"/merge\b",
        r"/pulls/[^\"']*/reviews",
        r"/statuses/",
        r"/git/refs",
        r"/contents/",
        r"\bgit\b[\"', ]+(push|commit|merge|checkout|reset)\b",
        r"\"(push|commit|merge)\"",
    ]
    for pattern in forbidden:
        assert not re.search(pattern, text), pattern
    gh = (src / "github.py").read_text("utf-8")
    assert gh.count("self._http.") == 1 and "self._http.post(" in gh
