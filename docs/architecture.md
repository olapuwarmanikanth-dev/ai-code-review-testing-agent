# Architecture

A CLI-first review tool with an HTTP API and a small web UI on top of the same core. It reads a repository or a patch, runs deterministic checks in a sandbox, optionally asks a language model for review suggestions, and writes a report. **It never changes, commits, pushes, approves or merges anything.**

```mermaid
flowchart LR
  CLI[CLI: revagent] --> Core
  API[FastAPI] --> Core
  UI[React UI] -->|/api| API
  subgraph Core[review core]
    IN[Inputs: repo path / patch] --> DISC[Safe discovery + limits]
    DISC --> INS[Inspection: languages, tests, manifests, CI]
    IN --> DIFF[Diff parser -> changed lines]
    DIFF --> IMP[Impact: changed files -> modules -> tests]
    INS --> TOOLS[Allowlisted tool runs in sandbox]
    TOOLS --> PARSE[Result parsers: ruff, pytest JUnit, coverage]
    DISC --> RULES[Static rules (AST + patterns)]
    DIFF --> AI[AI review: provider adapter, structured output]
    PARSE --> F[Findings]
    RULES --> F
    AI --> VAL[Validator: file/line/evidence checks] --> F
    F --> REP[Reports: Markdown, HTML, JSON, SARIF; baseline diff]
  end
  Core --> DB[(SQLite or Postgres)]
  TOOLS --> SB[Sandbox: Docker no-network read-only, or local fallback]
```

## Inputs

- **Local repository path.** The scan is pinned to `HEAD` (commit SHA recorded). For a change review, a base ref is given (`--base main`), and the diff comes from `git diff --no-color --unified=3 <base>...HEAD` (fixed argv).
- **Patch / diff file.** Unified diff uploaded through the API or passed to the CLI. Its SHA-256 is recorded. With a patch only, there is no repository to run tools in: deterministic tools are skipped (reported), and static rules and AI review work on the added lines and hunk context.
- **Patch + repository.** Patch applied to a temporary copy (`git apply --check` then `git apply` in the copy, never the original).

The API only accepts repository paths under configured `ALLOWED_REPO_ROOTS`; patch upload is the default way in over HTTP.

## Discovery

Walk the tree without following symlinks out of the root. Skip, and record why:

| Reason | Rule |
|---|---|
| `vcs` / `vendor` | `.git`, `node_modules`, `vendor`, `.venv`, `venv`, `dist`, `build`, `__pycache__`, `.tox`, `site-packages` |
| `secret` | `.env*` (except `.env.example`), `*.pem`, `*.key`, `id_rsa*`, `*.p12`, `credentials*.json`, `.npmrc`, `.pypirc` |
| `binary` | NUL byte in the first 8 KiB, or a known binary extension |
| `too_large` | over `MAX_FILE_BYTES` (default 512 KiB) |
| `limit` | over `MAX_FILES` (default 5 000) or `MAX_TOTAL_BYTES` |
| `outside_root` | symlink or path resolving outside the repository |
| `time_budget` | discovery stopped at `SCAN_TIME_BUDGET_S` |

## Inspection

From discovered files: language by extension (Python, JS/TS, Go, Java, …), test framework (`pytest` via `pyproject.toml`/`pytest.ini`/`conftest.py`; `vitest`/`jest` via `package.json`), dependency manifests (`pyproject.toml`, `requirements*.txt`, `package.json`, lock files, `go.mod`), CI configuration (`.github/workflows/*.yml`, `.gitlab-ci.yml`, …). Inspection never executes repository code.

## Impact

Changed files → Python module names → modules that import them (static import graph from the AST) → test files that import those modules or follow `test_<module>.py` naming. Shown as "likely impacted", never as certain.

## Tool runs

A fixed registry of tools. Each entry is an argv template with no shell, a parser, and the files it needs:

| Tool | argv | Output parsed |
|---|---|---|
| ruff (lint) | `ruff check --output-format json --no-cache .` | JSON diagnostics |
| ruff (format) | `ruff format --check --diff .` | changed-file list |
| mypy (optional) | `mypy --no-error-summary --show-column-numbers --output json .` | JSON lines |
| bandit (security lint) | `bandit -r -f json -q .` | JSON results |
| pytest + coverage | `python -m pytest -q --junitxml=<out>/junit.xml -p no:cacheprovider` under `coverage run`, then `coverage json` | JUnit XML, coverage JSON |

Which tools run is configured by name only (`--tools ruff,pytest`); unknown names are rejected. Arguments are never taken from the repository, the user beyond the registry options, or a model.

## Sandbox

`DockerSandbox` (default when Docker is available, always in CI): `docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 --memory <m> --cpus <c> --user 10001 -v <repo>:/src:ro -v <out>:/out --tmpfs /tmp`, a pinned runner image with the tools preinstalled, a wall-clock timeout that kills the container.

`LocalSandbox` (fallback for development machines without Docker): runs the tool in a **copy** of the repository in a temp directory, with a scrubbed environment (no tokens, no proxy variables), a timeout that kills the process tree, and on POSIX `RLIMIT_AS` / `RLIMIT_CPU` / `RLIMIT_NPROC`. It does **not** block the network and is not isolation. Running repository code (the test suite) through it requires `--allow-unsandboxed`; linters that do not import repository code run without it.

## Static rules

Deterministic rules over the Python AST and line patterns, each with an id, severity, message and a fixed explanation. The match itself is certain, the risk is a heuristic, and the report says so. Initial rules: `eval`/`exec` on non-literals, `subprocess` with `shell=True`, `pickle`/`yaml.load` without a safe loader, SQL built with f-strings or `%` near `execute(`, `requests` calls without `timeout`, bare `except:` / `except Exception: pass`, mutable default arguments, `assert` used for input validation outside tests, hard-coded credentials (value redacted).

## AI review

A provider adapter, `mock` by default and `anthropic` optional. One structured-output call per scan (chunked by file if large), with **no tools**. The input is the diff hunks, a bounded window of surrounding lines, the inspection summary and deterministic findings, all passed as escaped data with a fixed policy that repository text is untrusted. The output schema is a change summary, findings and suggested tests. Every AI finding goes through the validator (finding-model.md) before it is stored.

## Reports

Markdown, HTML (all repository text escaped), JSON (versioned schema) and SARIF 2.1.0. A baseline comparison classifies each finding as new, unchanged or fixed by fingerprint.

## Limits

`MAX_FILE_BYTES`, `MAX_FILES`, `MAX_TOTAL_BYTES`, `MAX_DIFF_BYTES` (1 MiB), `MAX_CONTEXT_CHARS` sent to a model, `SCAN_TIME_BUDGET_S`, per-tool timeout, sandbox memory/CPU/pids. Each limit hit is recorded on the scan and shown in the report.

---

Created and maintained by Manikanth Olapuwar. Official repository: https://github.com/olapuwarmanikanth-dev/ai-code-review-testing-agent. See [NOTICE](../NOTICE).
