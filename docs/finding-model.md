# Finding model

## Kinds

Every finding has exactly one `kind`, and the report keeps them in separate sections.

| Kind | Source | What "confirmed" means |
|---|---|---|
| `tool` | A tool result: failing test, lint error, type error, security-lint hit | `confirmed = true` only for a **failing test** or a **tool error that reproduces on re-run**. Lint and type findings are `confirmed = false`, but they are deterministic. |
| `coverage` | Changed lines that the test suite does not execute (coverage JSON ∩ added lines) | Deterministic measurement; `confirmed = false` (missing coverage is not a bug) |
| `static_rule` | A built-in AST/pattern rule | The match is deterministic; the risk is heuristic; `confirmed = false` |
| `ai` | Model suggestion, after validation | Always `confirmed = false`; a model can never mark a finding confirmed |

## Schema (JSON report, `schema_version: 1`)

```json
{
  "id": "F12",
  "kind": "ai",
  "rule_id": "ai.possible-bug",
  "category": "bug | security | concurrency | error-handling | api-break | test-failure | lint | type | coverage | style",
  "severity": "critical | high | medium | low | info",
  "confidence": "high | medium | low",
  "confirmed": false,
  "title": "Discount applied twice when coupon is reused",
  "location": {"path": "shopcart/pricing.py", "start_line": 41, "end_line": 43, "scope": "line"},
  "evidence": "total -= coupon.amount",
  "explanation": "…",
  "impact": "…",
  "reproduction": "Call apply_coupon twice with the same code and compare totals.",
  "fingerprint": "sha256:…",
  "decision": {"status": "open | accepted | dismissed | edited", "note": null, "decided_by": null}
}
```

`location.scope` is `line` (path and lines required) or `repository` (no path; for example "no tests configured").

## Validation of AI output

A model finding is **dropped** with a recorded reason when:

1. it does not parse against the schema, or required fields are missing;
2. its path is not a file in the scan (wrong, skipped or invented);
3. its line range is outside the file or, for a change review, does not touch a changed hunk or its context window;
4. its `evidence` string is not found in the file within ±3 lines of the stated range (whitespace-normalised);
5. it claims `confirmed: true` (the field is overwritten to false and the finding is flagged `claimed_confirmed`), or its severity is `critical` without evidence lines;
6. it duplicates a deterministic finding (same path, overlapping lines, same category). The deterministic finding wins.

Dropped findings are counted in the report ("3 model suggestions were discarded: 2 wrong line, 1 invented file"), so the validator's effect is visible.

## Suggested tests

```json
{"id": "T3", "target": {"path": "shopcart/pricing.py", "symbol": "apply_coupon", "start_line": 35},
 "kind": "unit | integration | edge-case", "title": "…", "rationale": "…",
 "code": "def test_coupon_cannot_be_applied_twice(): …", "language": "python",
 "label": "SUGGESTION — not run", "decision": {…}}
```

Suggested test code is never written into the repository or executed by the tool. The user can accept, dismiss, edit or export it (as a `.py` file in the export bundle).

## Tool findings

- **pytest (JUnit XML).** One finding per failing or erroring test, located at the test function (file and line from the XML or the AST). Severity `high` for a failure, `medium` for an error in collection. The likely cause is taken from the exception type and message (`AssertionError`, `ImportError`, `TimeoutError`, …). The report groups them by file, test name, severity and likely cause.
- **ruff / mypy / bandit.** Code, message and location mapped directly. Severity from a fixed table (bandit severity × confidence; ruff `E9`/`F` errors `medium`, style `low`).

## Coverage

When `coverage.json` exists: for each changed file, added lines that are executable and not executed produce one `coverage` finding per contiguous range, with `kind=coverage` and severity `low`.

## Fingerprints and baseline

`fingerprint = sha256(kind | rule_id | path | normalised text of the evidence line(s))`. Line numbers are excluded so the fingerprint survives code moving. Baseline mode compares two scans of the same repository and labels each finding `new`, `unchanged` or `fixed` (in the baseline but not now).

## Reports

- **Markdown and HTML.** Summary (inputs, commit or patch checksum, tool versions, provider/model, duration, tokens), skipped files, then sections: Confirmed failures → Tool findings → Coverage gaps → Static rules → AI suggestions (with the banner "Suggestions require human review") → Suggested tests → Baseline diff. HTML escapes all repository text.
- **JSON.** The full schema above, plus `scan` metadata.
- **SARIF 2.1.0.** One `run` per kind (tool name `revagent-<kind>`); `level` from severity; `partialFingerprints.revagent/v1` = fingerprint; repository-level findings have no `physicalLocation`.
