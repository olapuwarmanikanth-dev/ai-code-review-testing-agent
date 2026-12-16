# Data model

SQLAlchemy 2 models with Alembic migrations. SQLite is the default for the CLI (one file, `~/.revagent/revagent.db` or `REVAGENT_DB_URL`); PostgreSQL 16 is used by the API deployment and in CI.

```mermaid
erDiagram
  repositories ||--o{ scan_jobs : has
  scan_jobs ||--o{ scanned_files : lists
  scan_jobs ||--o{ tool_runs : runs
  scan_jobs ||--o{ findings : produces
  scan_jobs ||--o{ suggested_tests : proposes
  findings ||--o{ review_decisions : "decided by"
  suggested_tests ||--o{ review_decisions : "decided by"
  scan_jobs }o--o| scan_jobs : baseline
```

| Table | Key columns | Notes |
|---|---|---|
| repositories | id, name, kind (`local` / `patch` / `github`), location (path or `owner/repo`), default_branch, created_at | a patch-only scan gets a repository row named after the patch |
| scan_jobs | id, repository_id, status (`queued`/`running`/`succeeded`/`failed`), mode (`full`/`diff`/`patch`), head_sha, base_ref, base_sha, patch_sha256, config JSON (tools, limits, provider), limits_hit JSON, inspection JSON (languages, frameworks, manifests, CI), summary (AI change summary, nullable), provider, model, input_tokens, output_tokens, cost_usd (nullable), ai_dropped JSON (reason → count), baseline_scan_id, started_at, finished_at, duration_ms, error | head SHA or patch checksum always present |
| scanned_files | id, scan_id, path, language, size_bytes, sha256, status (`scanned` / `skipped`), skip_reason, changed (bool), added_lines JSON | no file content stored |
| tool_runs | id, scan_id, tool, version, argv JSON, sandbox (`docker`/`local`), exit_code, status (`ok`/`findings`/`failed`/`timeout`/`skipped`), duration_ms, stdout_tail, stderr_tail (redacted, ≤ 4 KiB each), skip_reason | exact command recorded for reproducibility |
| findings | id, scan_id, kind, rule_id, category, severity, confidence, confirmed, title, path (nullable), start_line, end_line, scope, evidence (redacted, ≤ 20 lines), explanation, impact, reproduction, fingerprint, baseline_status (`new`/`unchanged`/null), tool_run_id (nullable), flags JSON | indexes on (scan_id, kind), fingerprint |
| suggested_tests | id, scan_id, path, symbol, start_line, kind, title, rationale, code, language | always labelled as suggestions in reports |
| review_decisions | id, finding_id or suggested_test_id, status (`accepted`/`dismissed`/`edited`), note, edited_text, decided_by, created_at | the latest row is the current decision; history kept |
| integrations | id, kind (`github`), enabled, settings JSON (repository, allowed actions), created_at | secrets are never stored here; tokens come from the environment |
| audit_events | id, actor, action, entity_type, entity_id, details JSON, created_at | scan create/delete, decision, export, PR-comment request/post, purge |

## Retention

- Source code is not stored. The only stored excerpts are finding evidence (redacted, at most 20 lines), test suggestions and redacted tool output tails.
- Temporary repository copies and sandbox output directories are deleted when the scan ends, including on failure.
- `revagent purge --days N` and `DELETE /api/v1/scans/{id}` delete a scan and everything under it; the audit event keeps only ids and counts. The default retention is 30 days (`RETENTION_DAYS`).
