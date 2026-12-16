# Requirements Traceability Matrix — Project 4

Source: Portfolio Master Blueprint, Project 4 (AI Software Testing and Code Review Agent) and the common standards.

Status values: `TODO`, `PARTIAL`, `DONE`, `BLOCKED`, `NOT IMPLEMENTED`. The Evidence column names real files and tests and is filled in only once they exist. "Plan" names the design document and the phase that builds it.

## A. Repository inspection

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-001 | Local repository path and uploaded patch/diff | 2–3 | architecture.md § Inputs | TODO |
| REQ-002 | Optional GitHub integration with least-privilege scopes and explicit token configuration | 6 | security.md T6; api.md § GitHub | TODO |
| REQ-003 | Detect language, structure, test framework, dependency manifests, CI config | 2 | architecture.md § Inspection | TODO |
| REQ-004 | Analyse changed files and impacted modules; exclude secrets, binaries, vendor folders | 2–3 | architecture.md § Discovery, § Impact | TODO |
| REQ-005 | Limit file size, context size, scan time; report skipped files and why | 2–3 | architecture.md § Limits | TODO |

## B. Deterministic checks

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-006 | Configurable linters, formatters, type checks, dependency checks and test suite in a sandboxed process | 3–4 | architecture.md § Tool runs; security.md T1 | TODO |
| REQ-007 | Parse test results; group failures by file, test, severity, likely cause | 3 | finding-model.md § Tool findings | TODO |
| REQ-008 | Missing coverage for changed code where coverage tooling is available | 3 | finding-model.md § Coverage | TODO |
| REQ-009 | Static rules for risky patterns; confirmed findings separated from heuristics | 3 | finding-model.md § Kinds | TODO |

## C. AI-assisted review

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-010 | Summarise change purpose and likely impact | 5 | architecture.md § AI review | TODO |
| REQ-011 | Suggest unit/integration/edge-case tests, labelled as suggestions | 5 | finding-model.md § Suggested tests | TODO |
| REQ-012 | Possible bugs, security, races, error handling, breaking API changes with file/line | 5 | finding-model.md § AI findings | TODO |
| REQ-013 | Each AI finding: evidence, confidence, impact, reproduction idea, reviewer decision | 5 | finding-model.md § Schema | TODO |
| REQ-014 | No "confirmed" bug unless reproduced by a deterministic test or tool | 5 | finding-model.md § Validation | TODO |
| REQ-015 | Accept, dismiss, edit, export suggestions; never auto-commit or auto-merge | 5–6 | api.md § Decisions | TODO |

## D. Reports and integrations

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-016 | Markdown/HTML report and machine-readable JSON | 4 | finding-model.md § Reports | TODO |
| REQ-017 | GitHub PR comment disabled by default, explicit confirmation | 6 | api.md § GitHub | TODO |
| REQ-018 | Scan history, tool versions, model/provider, duration, token/cost estimate | 4–6 | data-model.md | TODO |
| REQ-019 | Baseline mode: compare new findings against an earlier scan | 4 | finding-model.md § Fingerprints and baseline | TODO |

## E. Data model and persistence

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-020 | Tables: repositories, scan_jobs, scanned_files, tool_runs, findings, suggested_tests, review_decisions, integrations, audit_events | 2 | data-model.md | TODO |
| REQ-021 | Store commit SHA or patch checksum and tool/model versions | 2–4 | data-model.md | TODO |
| REQ-022 | Do not store full source longer than needed; retention and deletion | 6 | data-model.md § Retention; security.md T8 | TODO |

## F. CLI and API

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-023 | CLI: inspect, scan, test-suggestions, report, version | 2–5 | api.md § CLI | TODO |
| REQ-024 | API: POST /scans, GET /scans/{id}, GET /scans/{id}/report, POST /findings/{id}/decision | 4 | api.md § HTTP | TODO |
| REQ-025 | Optional GitHub webhook with signature verification; PR-comment endpoint behind explicit approval | 6 | api.md § GitHub | TODO |
| REQ-026 | SARIF export | 4 | finding-model.md § SARIF | TODO |

## G. Security, reliability, responsible use

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-027 | Untrusted code only in an isolated container: no network, resource limits, read-only source | 3 | security.md T1 | TODO |
| REQ-028 | Never execute LLM-proposed commands; fixed allowlist of tools and arguments | 3–5 | security.md T2 | TODO |
| REQ-029 | Protect tokens; no broad scopes; redact secrets from logs and reports | 2–6 | security.md T5, T6 | TODO |
| REQ-030 | Comments, README text, fixtures are untrusted prompt content | 5 | security.md T3 | TODO |
| REQ-031 | No automatic file changes, pushes, approvals or merges | all | security.md T4 | TODO |

## H. Testing and quality gates

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-032 | Unit tests: diff parser, language detection, finding schema, report generation | 2–4 | | TODO |
| REQ-033 | Mock LLM tests: malformed output, unsupported claims, missing line references | 5 | | TODO |
| REQ-034 | Sandbox tests: timeout, memory limit, network disabled, path traversal | 3 | | TODO |
| REQ-035 | Regression fixtures with known issues and known clean code | 3–7 | | TODO |
| REQ-036 | E2E scan of a sample repository; output references correct file and line | 7 | | TODO |
| REQ-037 | CI without GitHub credentials or paid model keys | 7 | | TODO |

## I. Definition of Done and presentation

| ID | Requirement | Phase | Plan / Evidence | Status |
|---|---|---|---|---|
| REQ-038 | CLI scans a demo repository and produces a reproducible report | 7 | | TODO |
| REQ-039 | Deterministic checks separated from AI suggestions | 3–5 | finding-model.md § Kinds | TODO |
| REQ-040 | Every finding links to a real file/line or is marked repository-level | 3–5 | finding-model.md § Validation | TODO |
| REQ-041 | Sandboxing, limits, secret redaction and deletion documented and tested | 3–6 | security.md | TODO |
| REQ-042 | README: install, usage, example report, architecture, security model, limitations | 8 | | TODO |
| REQ-043 | Sample repository with seeded bugs and tests (true and false positives visible) | 2–3 | | TODO |
| REQ-044 | Published sample report stating AI findings are suggestions | 8 | | TODO |
| REQ-045 | Tool versions and exact demo commands recorded | 7–8 | | TODO |
