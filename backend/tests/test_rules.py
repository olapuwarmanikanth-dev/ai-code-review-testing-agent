from __future__ import annotations

from typing import Any

import pytest
from conftest import SHOPCART

from revagent.discovery import discover, read_text
from revagent.redact import contains_secret, redact
from revagent.rules import RULES, scan_file

POSITIVE = {
    "RA001": 'cur.execute("SELECT * FROM t WHERE id = %s" % uid)\n',
    "RA002": "import pickle\nobj = pickle.loads(data)\n",
    "RA003": "import os\nos.system('ls ' + d)\n",
    "RA004": "eval(expr)\n",
    "RA005": "import yaml\ncfg = yaml.load(text)\n",
    "RA006": "import requests\nr = requests.get(url)\n",
    "RA007": "try:\n    f()\nexcept Exception:\n    pass\n",
    "RA008": "def f(x, acc={}):\n    return acc\n",
    "RA009": 'DB_PASSWORD = "hunter2-very-real"\n',
    "RA010": "breakpoint()\n",
    "RA011": "headers = {'Authorization': 'Bearer abcdefghijklmnop'}\n",
}
NEGATIVE = {
    "RA001": 'cur.execute("SELECT * FROM t WHERE id = ?", (uid,))\n',
    "RA002": "import json\nobj = json.loads(data)\n",
    "RA003": "import subprocess\nsubprocess.run(['ls', d], shell=False, check=True)\n",
    "RA004": "eval('1 + 1')\n",
    "RA005": "import yaml\ncfg = yaml.load(text, Loader=yaml.SafeLoader)\n",
    "RA006": "import requests\nr = requests.get(url, timeout=5)\n",
    "RA007": "try:\n    f()\nexcept ValueError:\n    log()\n",
    "RA008": "def f(x, acc=None):\n    return acc or []\n",
    "RA009": 'DB_PASSWORD = os.environ["DB_PASSWORD"]\nAPI_KEY = "changeme"\n',
    "RA010": "print('done')\n",
    "RA011": "headers = {'Authorization': f'Bearer {token}'}\n",
}


@pytest.mark.parametrize("rule_id", sorted(POSITIVE))
def test_rule_fires_on_risky_code(rule_id: str) -> None:
    found = [f for f in scan_file("app/mod.py", POSITIVE[rule_id]) if f.rule_id == rule_id]
    assert found, rule_id
    f = found[0]
    assert f.kind == "static_rule" and not f.confirmed and f.start_line and f.path == "app/mod.py"


@pytest.mark.parametrize("rule_id", sorted(NEGATIVE))
def test_rule_is_silent_on_safe_code(rule_id: str) -> None:
    assert [f.rule_id for f in scan_file("app/mod.py", NEGATIVE[rule_id])] == []


def test_every_rule_has_tests() -> None:
    assert set(POSITIVE) == set(NEGATIVE) == set(RULES)


def test_credentials_are_redacted_in_evidence() -> None:
    f = scan_file("cfg.py", 'ADMIN_PASSWORD = "s3cr3t-value-123"\n')[0]
    assert "s3cr3t" not in f.evidence and "[REDACTED]" in f.evidence


def test_syntax_errors_produce_no_invented_findings() -> None:
    assert scan_file("broken.py", "def (:\n") == []


def test_sample_repository_matches_the_answer_key(answer_key: dict[str, Any]) -> None:
    found = set()
    by_path: dict[str, list[str]] = {}
    for entry in discover(SHOPCART).files:
        for f in scan_file(entry.path, read_text(SHOPCART, entry.path)):
            found.add((f.rule_id, f.path, f.start_line))
            by_path.setdefault(entry.path, []).append(f.rule_id)
    for exp in answer_key["static_rules_required"]:
        assert (exp["rule_id"], exp["path"], exp["line"]) in found, exp
    for clean in answer_key["clean_files"]:
        assert clean not in by_path, (clean, by_path.get(clean))
    # Every static finding is in the answer key: no false positives on the fixture.
    expected = {(e["rule_id"], e["path"], e["line"]) for e in answer_key["static_rules_required"]}
    assert found == expected


@pytest.mark.parametrize(
    "secret",
    [
        "ghp_" + "a" * 36,
        "github_pat_" + "b" * 40,
        "AKIA" + "C" * 16,
        "sk-" + "d" * 30,
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
        'api_key = "zzzzzzzz"',
    ],
)
def test_redaction_masks_known_secret_formats(secret: str) -> None:
    out = redact(f"before {secret} after")
    assert "[REDACTED]" in out and contains_secret(secret)
    assert "zzzzzzzz" not in out and "aaaa" not in out


def test_redaction_leaves_normal_code_alone() -> None:
    code = "def total(a, b):\n    return a + b  # see issue 1234567890123\n"
    assert redact(code) == code
