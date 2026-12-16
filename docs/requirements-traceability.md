# Requirements Traceability Matrix — Project 4

Source: Portfolio Master Blueprint, Project 4 (AI Software Testing and Code Review Agent) and the common standards.

Summary: 44 DONE, 1 PARTIAL (REQ-006: no dependency vulnerability audit). Not run: a real model (no paid key, by decision) and real GitHub (fake transport only).

Status values: `TODO`, `PARTIAL`, `DONE`, `BLOCKED`, `NOT IMPLEMENTED`. The Evidence column names real files and tests and is filled in only once they exist. "Plan" names the design document and the phase that builds it.

## A. Repository inspection

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-001 | Local repository path and uploaded patch/diff | 2–3 | `scanner.py` (`--repo`, `--patch`, both); test_scanner: test_patch_applied_to_a_copy_reports_the_change, test_patch_only_scan_needs_no_repository; test_api: test_patch_upload_scans_without_a_repository | DONE |
| REQ-002 | Optional GitHub integration with least-privilege scopes and explicit token configuration | 6 | `github.py`, `api.py` § GitHub; off unless `GITHUB_INTEGRATION_ENABLED` + `GITHUB_TOKEN`; minimum token documented in api.md; test_api: test_webhook_is_off_by_default_and_checks_signatures, test_comment_needs_preview_and_confirmation (fake transport). Not exercised against real GitHub | DONE |
| REQ-003 | Detect language, structure, test framework, dependency manifests, CI config | 2 | `inspection.py`; test_discovery: test_inspection_of_the_sample_repository, test_inspection_detects_js_frameworks_and_ci; CLI `revagent inspect` | DONE |
| REQ-004 | Analyse changed files and impacted modules; exclude secrets, binaries, vendor folders | 2–3 | `discovery.py`, `impact.py`, `scanner._focus_on_change`; test_discovery: test_skips_secrets_binaries_vendor_and_large_files; test_scanner: test_diff_mode_against_a_git_base | DONE |
| REQ-005 | Limit file size, context size, scan time; report skipped files and why | 2–3 | `discovery.Limits`, `MAX_CONTEXT_CHARS`, `SCAN_TIME_BUDGET_S`, tool timeouts; skipped files listed in every report; test_discovery: test_file_count_limit_is_recorded, test_size_limit; test_ai: test_prompt_redacts_secrets_and_respects_the_budget | DONE |

## B. Deterministic checks

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-006 | Configurable linters, formatters, type checks, dependency checks and test suite in a sandboxed process | 3–4 | Fixed registry `tools.py`: ruff, ruff-format, mypy, bandit, pytest+coverage, in `DockerSandbox`/`LocalSandbox`. **Dependency vulnerability audit not implemented**: it needs a network advisory database and the sandbox has no network | PARTIAL |
| REQ-007 | Parse test results; group failures by file, test, severity, likely cause | 3 | `tools.parse_junit` (likely cause, reproduction command); report groups by file/test/severity/cause; test_scanner: test_only_test_failures_are_confirmed | DONE |
| REQ-008 | Missing coverage for changed code where coverage tooling is available | 3 | `scanner._coverage_findings` (changed lines not executed); docs/sample-report-patch.md shows `pricing.py:48-50` | DONE |
| REQ-009 | Static rules for risky patterns; confirmed findings separated from heuristics | 3 | `rules.py` RA001–RA011 (`static_rule`, never confirmed); dedupe against tool equivalents; test_rules (all 11 rules, positive and negative), test_scanner: test_static_rules_defer_to_equivalent_tool_findings | DONE |

## C. AI-assisted review

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-010 | Summarise change purpose and likely impact | 5 | `ai.py` summary field, shown as "Change summary (AI, unverified)". Exercised with the scripted mock and a fake Anthropic transport; **no real model run** (no paid key, by decision) | DONE |
| REQ-011 | Suggest unit/integration/edge-case tests, labelled as suggestions | 5 | `ai._check_test`, `suggested_tests` labelled "SUGGESTION - not run", never written or executed; test_ai: test_suggested_tests_are_checked | DONE |
| REQ-012 | Possible bugs, security, races, error handling, breaking API changes with file/line | 5 | AI categories bug/security/concurrency/error-handling/api-break/performance with path and lines, re-checked against the file; test_ai: test_unsupported_claims_are_dropped | DONE |
| REQ-013 | Each AI finding: evidence, confidence, impact, reproduction idea, reviewer decision | 5 | Finding schema (evidence, confidence, impact, reproduction, decision); finding-model.md; test_store_report_cli: test_saved_scan_round_trips_into_the_report_document | DONE |
| REQ-014 | No "confirmed" bug unless reproduced by a deterministic test or tool | 5 | Only failing tests are `confirmed`; model `confirmed: true` is overwritten and flagged; test_scanner: test_only_test_failures_are_confirmed; test_ai: test_scripted_mock_review_keeps_supported_findings_and_counts_the_rest | DONE |
| REQ-015 | Accept, dismiss, edit, export suggestions; never auto-commit or auto-merge | 5–6 | `store.decide`, CLI `decide`, API decision routes, UI Accept/Dismiss/Edit/Reopen, export md/html/json/sarif; test_store_report_cli: test_decisions_are_validated_audited_and_latest_wins; test_api: test_source_has_no_write_paths; e2e review.spec.ts | DONE |

## D. Reports and integrations

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-016 | Markdown/HTML report and machine-readable JSON | 4 | `report.py` (Markdown, HTML with escaping + CSP, JSON); docs/sample-report.md; test_store_report_cli: test_html_escapes_repository_text_and_has_a_strict_csp, test_markdown_fences_survive_backticks_and_secrets_are_redacted | DONE |
| REQ-017 | GitHub PR comment disabled by default, explicit confirmation | 6 | Disabled by default; preview + `confirm_token` bound to the exact body, repository and PR; only deterministic results are posted; test_api: test_comment_needs_preview_and_confirmation | DONE |
| REQ-018 | Scan history, tool versions, model/provider, duration, token/cost estimate | 4–6 | `scan_jobs` (provider, model, tokens, cost estimate, duration, config), `tool_runs` (version, argv); CLI `list`, `GET /scans`, UI history. Cost estimate uses the published per-token price table in `ai.PRICES` | DONE |
| REQ-019 | Baseline mode: compare new findings against an earlier scan | 4 | `store.apply_baseline` (new/unchanged/fixed via line-independent fingerprints); `--baseline`, `POST /scans/{id}/baseline`; test_store_report_cli: test_baseline_marks_new_unchanged_and_fixed | DONE |

## E. Data model and persistence

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-020 | Tables: repositories, scan_jobs, scanned_files, tool_runs, findings, suggested_tests, review_decisions, integrations, audit_events | 2 | `db.py`; migration `0001_initial_schema.py` (round-trip + `alembic check` on SQLite locally and PostgreSQL in CI) | DONE |
| REQ-021 | Store commit SHA or patch checksum and tool/model versions | 2–4 | `head_sha`, `base_sha`, `patch_sha256`, tool versions, provider/model stored and shown in every report | DONE |
| REQ-022 | Do not store full source longer than needed; retention and deletion | 6 | No source text stored (paths, hashes, evidence excerpts only; temp copies deleted after the scan); `delete`, `purge --days`, `RETENTION_DAYS`; test_store_report_cli: test_delete_and_retention_purge_remove_everything | DONE |

## F. CLI and API

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-023 | CLI: inspect, scan, test-suggestions, report, version | 2–5 | `cli.py`: version, inspect, scan, report, list, test-suggestions, decide, delete, purge, serve; test_store_report_cli: test_cli_* | DONE |
| REQ-024 | API: POST /scans, GET /scans/{id}, GET /scans/{id}/report, POST /findings/{id}/decision | 4 | `api.py`; test_api: test_scan_lifecycle_report_decisions_baseline_delete | DONE |
| REQ-025 | Optional GitHub webhook with signature verification; PR-comment endpoint behind explicit approval | 6 | HMAC-SHA256 `X-Hub-Signature-256`, constant-time compare; a webhook only records a pending review; test_api: test_webhook_is_off_by_default_and_checks_signatures | DONE |
| REQ-026 | SARIF export | 4 | `report.to_sarif` (one run per kind, partialFingerprints); validated against the vendored OASIS schema: test_sarif_validates_against_the_official_schema; docs/sample-report.sarif | DONE |

## G. Security, reliability, responsible use

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-027 | Untrusted code only in an isolated container: no network, resource limits, read-only source | 3 | `DockerSandbox`: --network none, --read-only, /src read-only, cap-drop ALL, no-new-privileges, pids/memory/cpu limits, user 10001; `Dockerfile.runner`; test_sandbox: test_docker_* (run in CI; skipped on the dev machine, which has no Docker). Repository code runs locally only with `--allow-unsandboxed`; the API never allows it | DONE |
| REQ-028 | Never execute LLM-proposed commands; fixed allowlist of tools and arguments | 3–5 | Argv templates, no shell, unknown tools and extra args rejected; model text never reaches a process; test_sandbox: test_registry_rejects_unknown_tools_and_has_no_shell; test_ai: test_model_text_that_looks_like_a_command_is_only_stored_as_text | DONE |
| REQ-029 | Protect tokens; no broad scopes; redact secrets from logs and reports | 2–6 | `redact.py` on evidence, tool output tails, model input/output and reports; tokens are `SecretStr`, never logged; test_sandbox: test_output_tails_are_redacted; test_rules: test_credentials_are_redacted_in_evidence; test_api: comment test checks audit has no token | DONE |
| REQ-030 | Comments, README text, fixtures are untrusted prompt content | 5 | Fixed policy; repository text escaped inside `<file>` elements; injection fixture `shopcart/storage.py:3-4`; test_ai: test_prompt_treats_repository_text_as_escaped_data, test_a_model_cannot_remove_deterministic_findings | DONE |
| REQ-031 | No automatic file changes, pushes, approvals or merges | all | Scans work on temp copies; test_scanner: test_scan_never_modifies_the_repository; test_api: test_source_has_no_write_paths, tree-hash check in test_scan_lifecycle_report_decisions_baseline_delete | DONE |

## H. Testing and quality gates

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-032 | Unit tests: diff parser, language detection, finding schema, report generation | 2–4 | tests/test_diff.py, test_discovery.py, test_rules.py, test_store_report_cli.py | DONE |
| REQ-033 | Mock LLM tests: malformed output, unsupported claims, missing line references | 5 | tests/test_ai.py (malformed replies, invented files, wrong lines, missing evidence, duplicates, refusal, truncation) | DONE |
| REQ-034 | Sandbox tests: timeout, memory limit, network disabled, path traversal | 3 | tests/test_sandbox.py (timeout local + Docker, memory limit, no network, read-only source), test_discovery: test_path_traversal_is_refused, test_api: test_patch_upload_with_traversal_fails_the_job | DONE |
| REQ-035 | Regression fixtures with known issues and known clean code | 3–7 | sample_repos/shopcart + `shopcart.expected.json` (required, allowed, clean files); test_rules: test_sample_repository_matches_the_answer_key; test_scanner: test_full_scan_finds_every_seeded_issue, test_clean_files_have_no_findings | DONE |
| REQ-036 | E2E scan of a sample repository; output references correct file and line | 7 | frontend/e2e/review.spec.ts (real API, sample repository, `shopcart/storage.py:15`, `pricing.py:23-27`); CI compose smoke test | DONE |
| REQ-037 | CI without GitHub credentials or paid model keys | 7 | .github/workflows/ci.yml: `AI_PROVIDER=mock`, no secrets used | DONE |

## I. Definition of Done and presentation

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-038 | CLI scans a demo repository and produces a reproducible report | 7 | `scripts/sample-report.sh`; CI regenerates and checks it against the answer key (`scripts/check_sample_report.py`) | DONE |
| REQ-039 | Deterministic checks separated from AI suggestions | 3–5 | Separate kinds and report sections; AI in its own labelled section; SARIF runs per kind | DONE |
| REQ-040 | Every finding links to a real file/line or is marked repository-level | 3–5 | Validator requires a scanned path and in-range lines; `location.scope` is `line`, `file` or `repository` | DONE |
| REQ-041 | Sandboxing, limits, secret redaction and deletion documented and tested | 3–6 | docs/security.md + the tests listed under REQ-027–REQ-034 | DONE |
| REQ-042 | README: install, usage, example report, architecture, security model, limitations | 8 | README.md | DONE |
| REQ-043 | Sample repository with seeded bugs and tests (true and false positives visible) | 2–3 | sample_repos/shopcart (seeded bugs, clean files, failing test, injection fixture), shopcart-gift-card.patch, shopcart.mock-ai.json (true and false positives) | DONE |
| REQ-044 | Published sample report stating AI findings are suggestions | 8 | docs/sample-report.md ("Suggestions require human review; none of them is a confirmed bug") | DONE |
| REQ-045 | Tool versions and exact demo commands recorded | 7–8 | Tool versions in every report; backend/requirements.lock; README § Demo commands | DONE |
