# Review report — scan 1

| | |
|---|---|
| Repository | shopcart (local) |
| Mode | full |
| Commit | — |
| revagent | 0.1.0 (rules v1, report schema v1) |
| Sandbox | local |
| AI review | mock / mock-scripted |
| Tokens | 1965 in / 952 out |
| Duration | 6.8 s |
| Files | 10 scanned, 2 skipped |

> revagent never changes, commits, pushes, approves or merges code. Deterministic findings and AI suggestions are reported separately.

## Overview

- Confirmed failures: **1**
- Tool findings: **8**
- Coverage gaps in the change: **0**
- Static rules: **0**
- AI suggestions: **2**
- Suggested tests: **2**
- Model suggestions discarded by the validator: 1 duplicates a deterministic finding, 1 evidence not in file, 1 file not in scan, 1 invalid value, 1 line out of range, 1 missing fields

## Change summary (AI, unverified)

Cart pricing helpers with coupon, bulk discount and shipping rules, plus SQLite/pickle persistence helpers.

## Tool runs

| Tool | Version | Status | Exit | Time | Command |
|---|---|---|---|---|---|
| ruff | 0.17.7 | findings | 0 | 265 ms | `python -m ruff check --output-format json --no-cache --exit-zero .` |
| bandit | 1.9.4 | findings | 0 | 1032 ms | `python -m bandit -r -f json -q --exit-zero -x ./tests,./test .` |
| pytest | 9.2.0 | findings | 1 | 3389 ms | `python -m coverage run --data-file $OUT/.coverage -m pytest -q -p no:cacheprovider --junitxml $OUT/junit.xml && python -m coverage json --data-file $OUT/.coverage -o $OUT/coverage.json --ignore-errors` |

## Confirmed failures (1)

Reproduced by a deterministic tool (a failing test).

| Test | Location | Likely cause | Reproduce |
|---|---|---|---|
| Test failure: test\_coupon\_can\_only\_be\_used\_once | `tests/test_pricing.py:16` | assertion failed: the code returned something the test did not expect | `python -m pytest 'tests/test\_pricing.py::test\_coupon\_can\_only\_be\_used\_once'` |

**Test failure: test\_coupon\_can\_only\_be\_used\_once**

```
assert 0 == 500
```


## Tool findings (8)

Reported by linters, type checkers and security lint.

### B602 subprocess\_popen\_with\_shell\_equals\_true

`shopcart/storage.py:23` · `bandit:B602` · high · confidence high · security · decision: open

subprocess call with shell=True identified, security issue.

Also matched built-in rule(s): RA003.

### B006 Do not use mutable data structures for parameter defaults

`shopcart/pricing.py:30` · `ruff:B006` · medium · confidence high · bug · decision: open

Do not use mutable data structures for parameter defaults

Also matched built-in rule(s): RA008.

### B608 hardcoded\_sql\_expressions

`shopcart/storage.py:15` · `bandit:B608` · medium · confidence medium · security · decision: open

Possible SQL injection vector through string-based query construction.

Also matched built-in rule(s): RA001.

### B301 blacklist

`shopcart/storage.py:19` · `bandit:B301` · medium · confidence high · security · decision: open

Pickle and modules that wrap it can be unsafe when used to deserialize untrusted data, possible security issue.

Also matched built-in rule(s): RA002.

### E722 Do not use bare \`except\`

`shopcart/storage.py:30` · `ruff:E722` · medium · confidence high · lint · decision: open

Do not use bare \`except\`

Also matched built-in rule(s): RA007.

### B105 hardcoded\_password\_string

`shopcart/settings.py:6` · `bandit:B105` · low · confidence medium · security · decision: open

Possible hardcoded password: '\[REDACTED\]'

Also matched built-in rule(s): RA009.

### B403 blacklist

`shopcart/storage.py:9` · `bandit:B403` · low · confidence high · security · decision: open

Consider possible security implications associated with pickle module.

### B404 blacklist

`shopcart/storage.py:11` · `bandit:B404` · low · confidence high · security · decision: open

Consider possible security implications associated with the subprocess module.


## Coverage gaps in the change (0)

Changed lines the test suite never executed.


## Static rules (0)

Deterministic pattern matches; the risk is a heuristic.


## AI suggestions (2)

Model suggestions, validated against the files. **Suggestions require human review; none of them is a confirmed bug.**

### apply\_coupon never marks the coupon as used

`shopcart/pricing.py:23-27` · `ai.bug` · high · confidence medium · bug · model claimed confirmed (ignored) · decision: open

The guard checks coupon.used but nothing sets it, so the same coupon can be applied repeatedly.

```
def apply_coupon(cart: Cart, coupon: Coupon, total: int) -> int:
    if coupon.used:
        return total
    cart.applied_coupons.append(coupon.code)
    return max(0, total - coupon.amount_cents)
```

**Impact:** Customers can stack one coupon many times and reduce the total to zero.

**How to reproduce:** Call apply\_coupon twice with the same Coupon; the second call subtracts the amount again.

### Free-shipping boundary excludes exactly 50.00

`shopcart/pricing.py:37` · `ai.bug` · medium · confidence medium · bug · decision: open

A subtotal of exactly 5000 cents pays shipping because the comparison is strict.

```
    if subtotal > 5000:
```

**Impact:** Orders at the advertised threshold are charged 4.99.

**How to reproduce:** shipping\_cents(5000) returns 499.


## Suggested tests (2)

Suggestions only: not written to the repository and not run.

### A coupon applied twice only discounts once

*unit test for `shopcart/pricing.py:None`* — decision: open

Pins the reuse bug reported above.

```python
from shopcart.models import Cart, Coupon
from shopcart.pricing import apply_coupon


def test_coupon_applied_twice_discounts_once():
    cart, coupon = Cart(), Coupon("SAVE5", 500)
    total = apply_coupon(cart, coupon, 2000)
    assert apply_coupon(cart, coupon, total) == 1500

```

### Free shipping starts at exactly 50.00

*edge-case test for `shopcart/pricing.py:None`* — decision: open

Boundary value for the strict comparison.

```python
from shopcart.pricing import shipping_cents


def test_free_shipping_at_threshold():
    assert shipping_cents(5000) == 0
    assert shipping_cents(4999) == 499

```


## Skipped files

| Path | Reason |
|---|---|
| shopcart/\_\_pycache\_\_/ | vcs_or_vendor |
| tests/\_\_pycache\_\_/ | vcs_or_vendor |
