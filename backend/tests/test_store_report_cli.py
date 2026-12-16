"""Persistence, baseline, decisions, retention, report formats and the CLI."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from conftest import SAMPLES, SHOPCART
from sqlalchemy.orm import Session

from revagent.ai import MockProvider, make_reviewer
from revagent.cli import main
from revagent.config import Settings
from revagent.db import AuditEvent, FindingRow, ReviewDecision, ScanJob, get_maker
from revagent.migrate import upgrade
from revagent.report import to_html, to_markdown, to_sarif
from revagent.scanner import ScanRequest, run_scan
from revagent.store import (
    NotFound,
    apply_baseline,
    decide,
    delete_scan,
    list_scans,
    purge,
    save_scan,
    scan_document,
)

SCRIPT = json.loads((SAMPLES / "shopcart.mock-ai.json").read_text("utf-8"))


def _settings() -> Settings:
    return Settings(_env_file=None)  # type: ignore[call-arg]


@pytest.fixture
def db(tmp_path: Path) -> Iterator[Session]:
    url = f"sqlite:///{(tmp_path / 't.db').as_posix()}"
    upgrade(url)
    with get_maker(url)() as s:
        yield s


def _scan(repo: Path = SHOPCART, ai: bool = True) -> Any:
    reviewer = make_reviewer("mock", _settings(), provider=MockProvider([SCRIPT])) if ai else None
    return run_scan(
        ScanRequest(repo=repo, tools=[], ai="mock" if ai else "off"), _settings(), reviewer
    )


def test_saved_scan_round_trips_into_the_report_document(db: Session) -> None:
    result = _scan()
    job = save_scan(db, result)
    db.commit()
    doc = scan_document(db, job.id)
    assert doc["schema_version"] == 1 and doc["scan"]["mode"] == "full"
    assert doc["scan"]["head_sha"] is None or len(doc["scan"]["head_sha"]) == 40
    assert len(doc["findings"]) == len(result.findings)
    assert {f["kind"] for f in doc["findings"]} == {"static_rule", "ai"}
    assert doc["files"]["scanned"] == len(result.discovery.files)
    assert all(t["label"] == "SUGGESTION - not run" for t in doc["suggested_tests"])
    assert all(f["decision"]["status"] == "open" for f in doc["findings"])
    assert doc["scan"]["ai_dropped"]["file not in scan"] == 1
    assert db.query(AuditEvent).filter_by(action="scan.create").count() == 1
    assert list_scans(db)[0]["findings"]["ai"] == 2


def test_baseline_marks_new_unchanged_and_fixed(db: Session, shopcart_copy: Path) -> None:
    first = save_scan(db, _scan(shopcart_copy, ai=False))
    storage = shopcart_copy / "shopcart" / "storage.py"
    text = storage.read_text("utf-8").replace("shell=True", "shell=False")
    storage.write_text(text + "\n\ndef load_any(blob):\n    return eval(blob)\n", "utf-8")
    second = save_scan(db, _scan(shopcart_copy, ai=False))
    counts = apply_baseline(db, second.id, first.id)
    db.commit()
    assert counts["new"] == 1 and counts["fixed"] == 1 and counts["unchanged"] >= 3
    doc = scan_document(db, second.id)
    assert [f["rule_id"] for f in doc["findings"] if f["baseline_status"] == "new"] == ["RA004"]
    assert doc["fixed_since_baseline"] == ["RA003 shopcart/storage.py:23"]
    with pytest.raises(ValueError, match="own baseline"):
        apply_baseline(db, second.id, second.id)


def test_decisions_are_validated_audited_and_latest_wins(db: Session) -> None:
    job = save_scan(db, _scan())
    fid = db.query(FindingRow).filter_by(scan_id=job.id).first().id  # type: ignore[union-attr]
    with pytest.raises(ValueError, match="edited_text"):
        decide(db, finding_id=fid, status="edited")
    with pytest.raises(ValueError, match="status"):
        decide(db, finding_id=fid, status="approved")
    with pytest.raises(NotFound):
        decide(db, finding_id=10_000, status="accepted")
    decide(db, finding_id=fid, status="accepted", actor="alice")
    decide(db, finding_id=fid, status="dismissed", note="false positive", actor="bob")
    db.commit()
    f = next(x for x in scan_document(db, job.id)["findings"] if x["id"] == fid)
    assert f["decision"]["status"] == "dismissed" and f["decision"]["decided_by"] == "bob"
    assert db.query(AuditEvent).filter_by(action="decision").count() == 2


def test_delete_and_retention_purge_remove_everything(db: Session) -> None:
    old, new = save_scan(db, _scan()), save_scan(db, _scan())
    fid = db.query(FindingRow).filter_by(scan_id=old.id).first().id  # type: ignore[union-attr]
    decide(db, finding_id=fid, status="accepted")
    old.started_at = datetime.now(UTC) - timedelta(days=40)
    db.commit()
    assert purge(db, 30) == 1
    db.commit()
    assert db.get(ScanJob, old.id) is None and db.get(ScanJob, new.id) is not None
    assert db.query(FindingRow).filter_by(scan_id=old.id).count() == 0
    assert db.query(ReviewDecision).count() == 0
    delete_scan(db, new.id)
    db.commit()
    assert db.query(ScanJob).count() == 0 and db.query(FindingRow).count() == 0
    assert db.query(AuditEvent).filter_by(action="retention.purge").count() == 1
    with pytest.raises(NotFound):
        delete_scan(db, new.id)


# --- reports ------------------------------------------------------------------------------------


@pytest.fixture
def hostile_doc(db: Session, tmp_path: Path) -> dict[str, Any]:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "x.py").write_text(
        '"""<script>alert(1)</script> ``` # heading"""\n'
        'token = "ghp_' + "a" * 36 + '"\n'
        "import pickle\n\ndef f(b):\n    return pickle.loads(b)\n",
        "utf-8",
    )
    job = save_scan(db, _scan(repo, ai=False))
    db.commit()
    return scan_document(db, job.id)


def test_html_escapes_repository_text_and_has_a_strict_csp(hostile_doc: dict[str, Any]) -> None:
    hostile_doc["scan"]["summary"] = "<img src=x onerror=alert(1)>"
    out = to_html(hostile_doc)
    assert "<img" not in out and "&lt;img" in out
    assert "default-src 'none'" in out and "<script" not in out


def test_markdown_fences_survive_backticks_and_secrets_are_redacted(
    hostile_doc: dict[str, Any],
) -> None:
    hostile_doc["findings"][0]["evidence"] = "a ``` b ```` c"
    out = to_markdown(hostile_doc)
    assert "`````\na ``` b ```` c\n`````" in out
    assert "ghp_" + "a" * 36 not in out and "ghp_" + "a" * 36 not in to_html(hostile_doc)


def test_sarif_shape(db: Session) -> None:
    doc = scan_document(db, save_scan(db, _scan()).id)
    sarif = json.loads(to_sarif(doc))
    assert sarif["version"] == "2.1.0"
    names = [r["tool"]["driver"]["name"] for r in sarif["runs"]]
    assert names == ["revagent-static_rule", "revagent-ai"]
    res = sarif["runs"][0]["results"][0]
    assert res["partialFingerprints"]["revagent/v1"].startswith("sha256:")
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
    assert res["level"] in {"error", "warning", "note"}
    rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} <= rule_ids
    assert all(r["properties"]["confirmed"] is False for r in sarif["runs"][1]["results"])


def test_sarif_validates_against_the_official_schema(db: Session) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema_file = Path(__file__).parent / "data" / "sarif-schema-2.1.0.json"
    if not schema_file.exists():
        pytest.skip("SARIF schema not vendored")
    doc = scan_document(db, save_scan(db, _scan()).id)
    jsonschema.validate(json.loads(to_sarif(doc)), json.loads(schema_file.read_text("utf-8")))


# --- CLI ----------------------------------------------------------------------------------------


def _cli(tmp_path: Path, *args: str) -> int:
    return main(["--db", f"sqlite:///{(tmp_path / 'cli.db').as_posix()}", *args])


def test_cli_scan_report_decide_delete(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("MOCK_AI_SCRIPT", str(SAMPLES / "shopcart.mock-ai.json"))
    out = tmp_path / "reports"
    code = _cli(
        tmp_path,
        "scan",
        "--repo",
        str(SHOPCART),
        "--tools",
        "",
        "--ai",
        "mock",
        "--format",
        "md,html,json,sarif",
        "--out",
        str(out),
    )
    assert code == 0
    assert sorted(p.name for p in out.iterdir()) == [
        "scan-1.html",
        "scan-1.json",
        "scan-1.md",
        "scan-1.sarif",
    ]
    doc = json.loads((out / "scan-1.json").read_text("utf-8"))
    assert {"RA001", "RA002", "RA003"} <= {f["rule_id"] for f in doc["findings"]}

    capsys.readouterr()
    assert _cli(tmp_path, "report", "1", "--format", "md") == 0
    assert "# Review report — scan 1" in capsys.readouterr().out
    assert _cli(tmp_path, "test-suggestions", "1") == 0
    assert "SUGGESTION - not run" in capsys.readouterr().out
    fid = str(doc["findings"][0]["id"])
    assert _cli(tmp_path, "decide", "--finding", fid, "--status", "dismissed") == 0
    assert _cli(tmp_path, "decide", "--finding", fid, "--status", "edited") == 2
    assert (
        _cli(
            tmp_path,
            "scan",
            "--repo",
            str(SHOPCART),
            "--tools",
            "",
            "--ai",
            "off",
            "--fail-on",
            "high",
            "--out",
            str(out),
        )
        == 1
    )
    assert _cli(tmp_path, "delete", "1") == 0
    assert _cli(tmp_path, "report", "1") == 2


@pytest.mark.parametrize(
    "args",
    [
        ["scan", "--tools", ""],
        ["scan", "--repo", "does-not-exist", "--tools", ""],
        ["scan", "--repo", str(SHOPCART), "--tools", "rm"],
        ["scan", "--repo", str(SHOPCART), "--tools", "", "--format", "pdf"],
        ["inspect", "nope"],
    ],
)
def test_cli_bad_input_exits_2(tmp_path: Path, args: list[str]) -> None:
    assert _cli(tmp_path, *args) == 2


def test_cli_inspect_and_version(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert _cli(tmp_path, "version") == 0
    assert _cli(tmp_path, "inspect", str(SHOPCART)) == 0
    out = capsys.readouterr().out
    data = json.loads(out[out.index("{") :])
    assert "Python" in data["languages"] and "pytest" in data["test_frameworks"]
