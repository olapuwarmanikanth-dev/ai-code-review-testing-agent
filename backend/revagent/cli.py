"""Command line interface.

Exit codes: 0 = ok, 1 = findings at or above --fail-on, 2 = bad input, 3 = internal error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from revagent import RULESET_VERSION, __version__
from revagent.config import Settings, get_settings
from revagent.report import RENDERERS, SEV_ORDER

EXIT_OK, EXIT_FINDINGS, EXIT_INPUT, EXIT_ERROR = 0, 1, 2, 3


class InputError(Exception):
    pass


def _db_url(args: argparse.Namespace, settings: Settings) -> str:
    return str(getattr(args, "db", None) or settings.revagent_db_url)


def _ready(url: str) -> None:
    from revagent.migrate import upgrade

    upgrade(url)


def _write_reports(doc: dict[str, Any], formats: list[str], out: Path) -> list[Path]:
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for fmt in formats:
        ext = {"md": "md", "html": "html", "json": "json", "sarif": "sarif"}[fmt]
        p = out / f"scan-{doc['scan']['id']}.{ext}"
        p.write_text(RENDERERS[fmt](doc), encoding="utf-8", newline="\n")
        written.append(p)
    return written


def _formats(value: str) -> list[str]:
    fmts = [f.strip() for f in value.split(",") if f.strip()]
    bad = [f for f in fmts if f not in RENDERERS]
    if bad or not fmts:
        raise InputError(
            f"unknown format(s): {', '.join(bad) or value!r}; choose from {', '.join(RENDERERS)}"
        )
    return fmts


def _fails(doc: dict[str, Any], threshold: str | None) -> int:
    if not threshold:
        return 0
    limit = SEV_ORDER[threshold]
    return sum(
        1
        for f in doc["findings"]
        if f["kind"] != "ai"
        and SEV_ORDER.get(f["severity"], 9) <= limit
        and f["decision"]["status"] != "dismissed"
    )


# --- commands -----------------------------------------------------------------------------------


def cmd_version(args: argparse.Namespace, settings: Settings) -> int:
    print(f"revagent {__version__} (rules v{RULESET_VERSION})")
    return EXIT_OK


def cmd_inspect(args: argparse.Namespace, settings: Settings) -> int:
    from revagent.discovery import Limits, discover
    from revagent.inspection import inspect_repo

    root = Path(args.path)
    if not root.is_dir():
        raise InputError(f"not a directory: {root}")
    disc = discover(
        root,
        Limits(
            settings.max_file_bytes,
            settings.max_files,
            settings.max_total_bytes,
            settings.scan_time_budget_s,
        ),
    )
    out = inspect_repo(disc).to_dict()
    out["files"] = len(disc.files)
    out["skipped"] = [{"path": s.path, "reason": s.reason} for s in disc.skipped]
    print(json.dumps(out, indent=2))
    return EXIT_OK


def cmd_scan(args: argparse.Namespace, settings: Settings) -> int:
    from revagent.db import session_scope
    from revagent.scanner import ScanInputError, ScanRequest, run_scan
    from revagent.store import apply_baseline, save_scan, scan_document
    from revagent.tools import UnknownTool

    formats = _formats(args.format)
    patch_text = None
    if args.patch:
        p = Path(args.patch)
        if not p.is_file():
            raise InputError(f"patch not found: {p}")
        patch_text = p.read_text(encoding="utf-8", errors="replace")
    req = ScanRequest(
        repo=Path(args.repo) if args.repo else None,
        base_ref=args.base,
        patch_text=patch_text,
        tools=[t for t in args.tools.split(",") if t]
        if args.tools is not None
        else ScanRequest().tools,
        ai=args.ai or settings.ai_provider,
        sandbox=args.sandbox or settings.sandbox,
        allow_unsandboxed=args.allow_unsandboxed,
    )
    reviewer = None
    if req.ai != "off":
        from revagent.ai import make_reviewer

        reviewer = make_reviewer(req.ai, settings)
    try:
        result = run_scan(req, settings, ai_review=reviewer)
    except (ScanInputError, UnknownTool) as exc:
        raise InputError(str(exc)) from exc
    url = _db_url(args, settings)
    _ready(url)
    with session_scope(url) as db:
        job = save_scan(db, result, actor="cli")
        if args.baseline:
            try:
                apply_baseline(db, job.id, args.baseline)
            except (LookupError, ValueError) as exc:
                db.rollback()
                raise InputError(f"baseline: {exc}") from exc
        db.commit()
        doc = scan_document(db, job.id)
    for p in _write_reports(doc, formats, Path(args.out)):
        print(f"wrote {p}")
    counts: dict[str, int] = {}
    for f in doc["findings"]:
        key = "confirmed" if f["confirmed"] else f["kind"]
        counts[key] = counts.get(key, 0) + 1
    print(
        f"scan {doc['scan']['id']}: {doc['scan']['mode']} mode, "
        f"{doc['files']['scanned']} files, findings {json.dumps(counts, sort_keys=True)}, "
        f"{doc['scan']['duration_ms'] / 1000:.1f} s"
    )
    n = _fails(doc, args.fail_on)
    if n:
        print(f"{n} non-AI finding(s) at or above '{args.fail_on}'", file=sys.stderr)
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_report(args: argparse.Namespace, settings: Settings) -> int:
    from revagent.db import session_scope
    from revagent.store import scan_document

    url = _db_url(args, settings)
    _ready(url)
    with session_scope(url) as db:
        doc = scan_document(db, args.scan_id)
    if args.out:
        for p in _write_reports(doc, _formats(args.format), Path(args.out)):
            print(f"wrote {p}")
    else:
        fmts = _formats(args.format)
        if len(fmts) != 1:
            raise InputError("printing to stdout needs exactly one format; use --out for several")
        sys.stdout.write(RENDERERS[fmts[0]](doc))
    return EXIT_OK


def cmd_list(args: argparse.Namespace, settings: Settings) -> int:
    from revagent.db import session_scope
    from revagent.store import list_scans

    url = _db_url(args, settings)
    _ready(url)
    with session_scope(url) as db:
        rows = list_scans(db, args.limit)
    for r in rows:
        print(
            f"{r['id']:>5}  {r['started_at'][:19]}  {r['mode']:<5}  {r['repository']:<24}  "
            f"{json.dumps(r['findings'], sort_keys=True)}"
        )
    return EXIT_OK


def cmd_test_suggestions(args: argparse.Namespace, settings: Settings) -> int:
    from revagent.db import session_scope
    from revagent.store import scan_document

    url = _db_url(args, settings)
    _ready(url)
    with session_scope(url) as db:
        doc = scan_document(db, args.scan_id)
    if not doc["suggested_tests"]:
        print("no suggested tests (they come from AI review: run `scan --ai mock|anthropic`)")
    for t in doc["suggested_tests"]:
        print(
            f"# [{t['id']}] {t['title']} ({t['kind']}) — {t['label']}, "
            f"decision: {t['decision']['status']}"
        )
        print(t["code"].rstrip() + "\n")
    return EXIT_OK


def cmd_decide(args: argparse.Namespace, settings: Settings) -> int:
    from revagent.db import session_scope
    from revagent.store import decide

    url = _db_url(args, settings)
    _ready(url)
    with session_scope(url) as db:
        try:
            d = decide(
                db,
                finding_id=args.finding,
                suggested_test_id=args.test,
                status=args.status,
                note=args.note,
                edited_text=args.edited_text,
                actor=args.actor,
            )
        except (LookupError, ValueError) as exc:
            raise InputError(str(exc)) from exc
        db.commit()
        print(f"decision {d.id}: {d.status}")
    return EXIT_OK


def cmd_delete(args: argparse.Namespace, settings: Settings) -> int:
    from revagent.db import session_scope
    from revagent.store import delete_scan

    url = _db_url(args, settings)
    _ready(url)
    with session_scope(url) as db:
        try:
            delete_scan(db, args.scan_id, actor=args.actor)
        except LookupError as exc:
            raise InputError(f"{exc} {args.scan_id} not found") from exc
        db.commit()
    print(f"deleted scan {args.scan_id}")
    return EXIT_OK


def cmd_purge(args: argparse.Namespace, settings: Settings) -> int:
    from revagent.db import session_scope
    from revagent.store import purge

    days = args.days if args.days is not None else settings.retention_days
    if days < 0:
        raise InputError("--days must be >= 0")
    url = _db_url(args, settings)
    _ready(url)
    with session_scope(url) as db:
        n = purge(db, days, actor=args.actor)
        db.commit()
    print(f"purged {n} scan(s) older than {days} day(s)")
    return EXIT_OK


def cmd_serve(args: argparse.Namespace, settings: Settings) -> int:
    import uvicorn

    uvicorn.run("revagent.api:app", host=args.host, port=args.port, log_config=None)
    return EXIT_OK


# --- parser -------------------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="revagent",
        description="Review code changes with deterministic tools first and AI suggestions second.",
    )
    p.add_argument("--db", help="database URL (default: REVAGENT_DB_URL or ~/.revagent)")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("version", help="print the version").set_defaults(fn=cmd_version)

    s = sub.add_parser("inspect", help="detect languages, test frameworks and CI")
    s.add_argument("path")
    s.set_defaults(fn=cmd_inspect)

    s = sub.add_parser("scan", help="scan a repository, a diff against a base ref, or a patch")
    s.add_argument("--repo", help="local repository path")
    s.add_argument("--base", help="base git ref: review only what changed since it")
    s.add_argument("--patch", help="unified diff file (applied to a copy of --repo if given)")
    s.add_argument("--tools", help="comma-separated tools (default: ruff,bandit,pytest; '' = none)")
    s.add_argument(
        "--ai",
        choices=["off", "mock", "anthropic"],
        help="AI review provider (default: AI_PROVIDER)",
    )
    s.add_argument("--sandbox", choices=["auto", "docker", "local"])
    s.add_argument(
        "--allow-unsandboxed",
        action="store_true",
        help="let tests run on this machine without Docker isolation",
    )
    s.add_argument("--baseline", type=int, help="earlier scan id to compare against")
    s.add_argument("--format", default="md,json", help="md,html,json,sarif (default: md,json)")
    s.add_argument("--out", default="reports", help="output directory (default: reports)")
    s.add_argument(
        "--fail-on",
        choices=list(SEV_ORDER),
        help="exit 1 if a non-AI finding is at or above this severity",
    )
    s.set_defaults(fn=cmd_scan)

    s = sub.add_parser("report", help="render a stored scan")
    s.add_argument("scan_id", type=int)
    s.add_argument("--format", default="md")
    s.add_argument("--out", help="directory; omit to print one format to stdout")
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser("list", help="list stored scans")
    s.add_argument("--limit", type=int, default=20)
    s.set_defaults(fn=cmd_list)

    s = sub.add_parser("test-suggestions", help="print a scan's suggested tests (not run)")
    s.add_argument("scan_id", type=int)
    s.set_defaults(fn=cmd_test_suggestions)

    s = sub.add_parser("decide", help="accept, dismiss or edit a finding or suggested test")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--finding", type=int)
    g.add_argument("--test", type=int)
    s.add_argument("--status", required=True, choices=["accepted", "dismissed", "edited", "open"])
    s.add_argument("--note")
    s.add_argument("--edited-text")
    s.add_argument("--actor", default="cli")
    s.set_defaults(fn=cmd_decide)

    s = sub.add_parser("delete", help="delete a scan and everything stored for it")
    s.add_argument("scan_id", type=int)
    s.add_argument("--actor", default="cli")
    s.set_defaults(fn=cmd_delete)

    s = sub.add_parser("purge", help="delete scans older than the retention period")
    s.add_argument("--days", type=int, help="default: RETENTION_DAYS")
    s.add_argument("--actor", default="cli")
    s.set_defaults(fn=cmd_purge)

    s = sub.add_parser("serve", help="run the HTTP API")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.set_defaults(fn=cmd_serve)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.fn(args, get_settings()))
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    except LookupError as exc:  # store.NotFound
        print(f"error: {exc} not found", file=sys.stderr)
        return EXIT_INPUT
    except Exception as exc:  # noqa: BLE001 - one clear message, exit 3
        print(f"internal error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
