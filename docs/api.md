# CLI and API contract

## CLI (`revagent`)

| Command | Purpose |
|---|---|
| `revagent version` | Tool version, rule-set version, schema version and detected tool versions (ruff, mypy, bandit, pytest, coverage, docker) |
| `revagent inspect <repo>` | Languages, structure, test framework, manifests, CI config and files that would be skipped (with reasons). Never runs repository code |
| `revagent scan <repo> [--base REF] [--patch FILE] [--tools ruff,bandit,pytest] [--ai mock\|anthropic\|off] [--sandbox docker\|local] [--allow-unsandboxed] [--baseline SCAN_ID] [--out DIR]` | Full or diff scan; stores the scan and writes `report.md`, `report.html`, `report.json`, `report.sarif` to `--out` |
| `revagent test-suggestions <scan-id> [--export DIR]` | List suggested tests; export accepted (or all) suggestions as files into DIR (never into the repository) |
| `revagent report <scan-id> [--format md\|html\|json\|sarif] [--out FILE]` | Re-render a stored scan |
| `revagent decide <finding-id> accept\|dismiss\|edit [--note TEXT]` | Record a reviewer decision |
| `revagent purge --days N` / `revagent delete <scan-id>` | Retention and deletion |

Exit codes: 0 = scan completed with no confirmed failures; 1 = confirmed failures present (useful as a CI gate); 2 = usage or input error; 3 = scan failed.

## HTTP API (`/api/v1`)

Single-tenant service; every request needs `Authorization: Bearer <API_TOKEN>` (from the environment).

| Method | Path | Notes |
|---|---|---|
| POST | /scans | multipart `patch` file **or** JSON `{repo_path, base_ref?, tools?, ai?}` (path must be under `ALLOWED_REPO_ROOTS`) → 202 `{id, status}`; runs in the background |
| GET | /scans | history: id, repository, mode, head SHA / patch checksum, status, counts by kind, provider/model, duration, tokens |
| GET | /scans/{id} | scan metadata, tool runs (versions, argv, exit codes), skipped files, findings, suggested tests, decisions |
| GET | /scans/{id}/report?format=md\|html\|json\|sarif | rendered report |
| POST | /scans/{id}/baseline | `{baseline_scan_id}` → recompute new/unchanged/fixed |
| DELETE | /scans/{id} | delete scan data (audited) |
| POST | /findings/{id}/decision | `{status: accepted\|dismissed\|edited, note?, edited_text?}` |
| POST | /suggested-tests/{id}/decision | same body |
| GET | /audit | audit events |
| GET | /health, /ready | liveness; DB + sandbox availability |

## GitHub (optional, off by default)

- `POST /api/v1/github/webhook` verifies `X-Hub-Signature-256` with `GITHUB_WEBHOOK_SECRET` (HMAC-SHA256, constant-time compare). A valid `pull_request` event only **creates a pending review request**; nothing is fetched or posted automatically.
- `POST /api/v1/scans/{id}/github-comment` → returns a preview of the exact comment body and a `confirm_token`; a second call with `{confirm_token}` posts it. Requires `GITHUB_INTEGRATION_ENABLED=true` and `GITHUB_TOKEN`; the endpoint refuses otherwise. Only a single issue comment is posted; no reviews, approvals, status changes or merges exist in the code.
- Minimum token: fine-grained, one repository, `Pull requests: Read and write` (comments) and `Contents: Read`.
