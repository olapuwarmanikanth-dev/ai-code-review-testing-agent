# Review report — scan 2

| | |
|---|---|
| Repository | shopcart (local) |
| Mode | patch |
| Commit | — |
| Patch SHA-256 | b7c6d91d95d9b2a328b21c5aa345c80a7e5a9b0ab5426728e319f35648dbfca8 |
| revagent | 0.1.0 (rules v1, report schema v1) |
| Sandbox | local |
| AI review | off |
| Tokens | 0 in / 0 out |
| Duration | 6.5 s |
| Files | 10 scanned, 0 skipped |

> revagent never changes, commits, pushes, approves or merges code. Deterministic findings and AI suggestions are reported separately.

## Overview

- Confirmed failures: **1**
- Tool findings: **2**
- Coverage gaps in the change: **1**
- Static rules: **0**
- AI suggestions: **0**
- Suggested tests: **0**

## Tool runs

| Tool | Version | Status | Exit | Time | Command |
|---|---|---|---|---|---|
| ruff | 0.17.7 | findings | 0 | 234 ms | `python -m ruff check --output-format json --no-cache --exit-zero .` |
| bandit | 1.9.4 | findings | 0 | 921 ms | `python -m bandit -r -f json -q --exit-zero -x ./tests,./test .` |
| pytest | 9.2.0 | findings | 1 | 3187 ms | `python -m coverage run --data-file $OUT/.coverage -m pytest -q -p no:cacheprovider --junitxml $OUT/junit.xml && python -m coverage json --data-file $OUT/.coverage -o $OUT/coverage.json --ignore-errors` |

## Confirmed failures (1)

Reproduced by a deterministic tool (a failing test).

| Test | Location | Likely cause | Reproduce |
|---|---|---|---|
| Test failure: test\_coupon\_can\_only\_be\_used\_once | `tests/test_pricing.py:16` | assertion failed: the code returned something the test did not expect | `python -m pytest 'tests/test\_pricing.py::test\_coupon\_can\_only\_be\_used\_once'` |

**Test failure: test\_coupon\_can\_only\_be\_used\_once**

```
assert 0 == 500
```


## Tool findings (2)

Reported by linters, type checkers and security lint.

### B006 Do not use mutable data structures for parameter defaults

`shopcart/pricing.py:30` · `ruff:B006` · medium · confidence high · bug · pre_existing · decision: open

Do not use mutable data structures for parameter defaults

Also matched built-in rule(s): RA008.

### B307 blacklist

`shopcart/pricing.py:48` · `bandit:B307` · medium · confidence high · security · in_change · decision: open

Use of possibly insecure function - consider using safer ast.literal\_eval.

Also matched built-in rule(s): RA004.


## Coverage gaps in the change (1)

Changed lines the test suite never executed.

### Changed lines 48-50 are not executed by the test suite

`shopcart/pricing.py:48-50` · `coverage:changed-lines-not-run` · low · confidence high · coverage · in_change · decision: open

Line coverage from \`coverage run -m pytest\`: these added lines never ran. Missing coverage is not a bug, but nothing tests this change.

```
    spent = eval(f"min({balance}, {total})")
    balances[code] = balance - spent
    return total - spent
```


## Static rules (0)

Deterministic pattern matches; the risk is a heuristic.


## AI suggestions (0)

Model suggestions, validated against the files. **Suggestions require human review; none of them is a confirmed bug.**
