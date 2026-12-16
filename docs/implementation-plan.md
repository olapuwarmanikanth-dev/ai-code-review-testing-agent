# Implementation Plan and Acceptance Criteria

| Phase | Scope | Acceptance (verified by running) |
|---|---|---|
| 1 | Design: architecture, finding model, data model, CLI/API contract, threat model, traceability | Docs reviewed against the blueprint |
| 2 | Scaffold: package `revagent`, config, JSON logging with redaction, models + Alembic, CLI skeleton (`version`, `inspect`), safe discovery with limits, inspection, unified-diff parser, sample repository with seeded bugs | unit tests: diff parser, discovery skips (secret, binary, vendor, symlink, size), language/framework detection, migrations |
| 3 | Deterministic checks: tool registry, sandbox (Docker + local), result parsers (ruff, bandit, mypy, JUnit, coverage), static rules, impact analysis, findings + fingerprints, `scan` | sandbox tests (timeout, memory, network off, read-only, path traversal); parser tests on recorded outputs; rule tests on fixtures with known issues and known clean code |
| 4 | Reports (Markdown, HTML, JSON, SARIF), baseline, HTTP API, decisions, history | report snapshot tests; SARIF schema validation; API tests |
| 5 | AI review: provider adapter (mock, anthropic), structured output, validator, suggested tests, injection defences; frontend (scan list, report view, decisions, export) | mock-LLM tests: malformed output, invented files, wrong lines, missing evidence, claimed confirmation, injection; vitest + Playwright |
| 6 | GitHub webhook + confirmed comment (fake transport), retention/purge, rate limits, security sweep | signature tests; no-write-path test; retention tests |
| 7 | CI (lint, types, tests incl. Docker sandbox tests, frontend, E2E, Docker smoke, gitleaks), Dockerfiles, compose; regression run: every expected finding in the sample repo found at the right file/line, clean files produce none | CI green; `docs/sample-report.md` regenerated from a committed command |
| 8 | README, case study, sample report, traceability audit, clean-clone check | clean clone follows the README |

## Assumptions

1. The deterministic toolchain targets Python repositories (ruff, mypy, bandit, pytest, coverage). Other languages get discovery, inspection, diff parsing, static secret/pattern rules and AI review, but no language-specific tool runs. This is stated in the README.
2. Docker is not installed on the development machine, so Docker sandbox tests are marked and run in CI (GitHub-hosted runners have Docker). Locally, the `LocalSandbox` tests run.
3. The default AI provider is a deterministic mock that reads scripted responses, so tests and the demo need no key. The Anthropic adapter is tested with a fake transport only. Paid evaluation is NOT RUN (user decision 2026-12-16).
4. GitHub integration is tested with a fake HTTP transport and is never called live.
5. The sample repository (`sample_repos/shopcart`) is self-written. It has an answer key (`expected_findings.json`) listing each seeded issue with file, line and rule, plus files that must stay clean.
