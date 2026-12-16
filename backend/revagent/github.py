"""Optional GitHub integration: webhook signature check and one issue comment, nothing else.

There is no code here (or anywhere in revagent) that pushes, approves, requests changes, sets
statuses or merges. The only write is `POST /repos/{owner}/{repo}/issues/{n}/comments`, and the API
only calls it after the user confirmed the exact body.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any

import httpx

API = "https://api.github.com"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
MAX_COMMENT = 60_000


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    if not header or not header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)


def comment_body(doc: dict[str, Any]) -> str:
    """Deterministic results only (confirmed failures and tool findings); AI suggestions are
    mentioned by count, never posted as if they were facts."""
    s = doc["scan"]
    confirmed = [f for f in doc["findings"] if f["confirmed"]]
    tools = [
        f
        for f in doc["findings"]
        if f["kind"] == "tool" and not f["confirmed"] and f["decision"]["status"] != "dismissed"
    ]
    ai = sum(1 for f in doc["findings"] if f["kind"] == "ai")
    lines = [f"### revagent review (scan {s['id']}, {s['mode']} mode)", ""]
    if confirmed:
        lines += ["**Failing tests**", ""]
        lines += [
            f"- `{f['location']['path']}:{f['location']['start_line']}` {f['title']}"
            + (f" — {f['extra'].get('likely_cause')}" if f["extra"].get("likely_cause") else "")
            for f in confirmed
        ]
        lines.append("")
    if tools:
        lines += ["**Tool findings**", ""]
        lines += [
            f"- `{f['location']['path']}:{f['location']['start_line']}` "
            f"`{f['rule_id']}` {f['title']}"
            for f in tools[:50]
        ]
        if len(tools) > 50:
            lines.append(f"- … and {len(tools) - 50} more")
        lines.append("")
    if not confirmed and not tools:
        lines += ["No failing tests or tool findings.", ""]
    if ai:
        lines.append(f"{ai} AI suggestion(s) are in the full report; they need human review.")
    lines.append(
        "_Posted after explicit confirmation. revagent never changes code, approves or merges._"
    )
    return "\n".join(lines)[:MAX_COMMENT]


def confirm_token(key: str, scan_id: int, repo: str, pr: int, body: str) -> str:
    msg = f"{scan_id}|{repo}|{pr}|{hashlib.sha256(body.encode()).hexdigest()}".encode()
    return hmac.new(key.encode(), msg, hashlib.sha256).hexdigest()


class GitHubClient:
    def __init__(self, token: str, transport: httpx.BaseTransport | None = None) -> None:
        self._http = httpx.Client(
            base_url=API,
            transport=transport,
            timeout=20,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "revagent",
            },
        )

    def post_issue_comment(self, repo: str, number: int, body: str) -> str:
        if not REPO_RE.match(repo) or number < 1:
            raise ValueError("invalid repository or pull request number")
        r = self._http.post(f"/repos/{repo}/issues/{number}/comments", json={"body": body})
        r.raise_for_status()
        return str(r.json().get("html_url", ""))
