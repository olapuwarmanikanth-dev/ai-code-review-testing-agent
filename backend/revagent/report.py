"""Render a scan document as Markdown, HTML, JSON or SARIF 2.1.0.

All repository text is untrusted: HTML escapes it, Markdown puts it in fences that are longer than
any backtick run inside it.
"""

from __future__ import annotations

import html
import json
import re
from typing import Any

SECTIONS = [
    ("confirmed", "Confirmed failures", "Reproduced by a deterministic tool (a failing test)."),
    ("tool", "Tool findings", "Reported by linters, type checkers and security lint."),
    ("coverage", "Coverage gaps in the change", "Changed lines the test suite never executed."),
    ("static_rule", "Static rules", "Deterministic pattern matches; the risk is a heuristic."),
    (
        "ai",
        "AI suggestions",
        "Model suggestions, validated against the files. **Suggestions require human review; none "
        "of them is a confirmed bug.**",
    ),
]
SEV_ORDER = {s: i for i, s in enumerate(["critical", "high", "medium", "low", "info"])}
SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _section(f: dict[str, Any]) -> str:
    return "confirmed" if f["confirmed"] else f["kind"]


def _loc(f: dict[str, Any]) -> str:
    loc = f["location"]
    if not loc["path"]:
        return "repository-level"
    if not loc["start_line"]:
        return str(loc["path"])
    end = loc["end_line"]
    lines = f"{loc['start_line']}" + (f"-{end}" if end and end != loc["start_line"] else "")
    return f"{loc['path']}:{lines}"


def _fence(text: str, lang: str = "") -> str:
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    ticks = "`" * max(3, longest + 1)
    return f"{ticks}{lang}\n{text}\n{ticks}"


def _md_text(text: str) -> str:
    """Inline Markdown from untrusted text: no HTML, no links, no emphasis surprises."""
    return re.sub(r"([\\`*_{}\[\]<>#|])", r"\\\1", text.replace("\n", " "))


def _sorted(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        findings,
        key=lambda f: (
            SEV_ORDER.get(f["severity"], 9),
            f["location"]["path"] or "",
            f["location"]["start_line"] or 0,
        ),
    )


def _summary_rows(doc: dict[str, Any]) -> list[tuple[str, str]]:
    s = doc["scan"]
    repo = s["repository"]
    rows = [
        ("Repository", f"{repo['name']} ({repo['kind']})"),
        ("Mode", s["mode"]),
        ("Commit", s["head_sha"] or "—"),
    ]
    if s["base_ref"]:
        rows.append(("Base", f"{s['base_ref']} ({s['base_sha']})"))
    if s["patch_sha256"]:
        rows.append(("Patch SHA-256", s["patch_sha256"]))
    cfg = s["config"]
    rows += [
        (
            "revagent",
            f"{cfg.get('revagent_version')} (rules v{cfg.get('ruleset_version')}, "
            f"report schema v{doc['schema_version']})",
        ),
        ("Sandbox", str(cfg.get("sandbox"))),
        ("AI review", f"{s['provider'] or 'off'}" + (f" / {s['model']}" if s["model"] else "")),
        (
            "Tokens",
            f"{s['input_tokens']} in / {s['output_tokens']} out"
            + (f" (~${s['cost_usd']:.4f})" if s["cost_usd"] is not None else ""),
        ),
        ("Duration", f"{s['duration_ms'] / 1000:.1f} s"),
        ("Files", f"{doc['files']['scanned']} scanned, {len(doc['files']['skipped'])} skipped"),
    ]
    if s["limits_hit"]:
        rows.append(("Limits hit", ", ".join(s["limits_hit"])))
    return rows


# --- Markdown -----------------------------------------------------------------------------------


def to_markdown(doc: dict[str, Any]) -> str:
    s = doc["scan"]
    out = [f"# Review report — scan {s['id']}", ""]
    out += ["| | |", "|---|---|"] + [f"| {k} | {_md_text(v)} |" for k, v in _summary_rows(doc)]
    out += [
        "",
        "> revagent never changes, commits, pushes, approves or merges code. Deterministic "
        "findings and AI suggestions are reported separately.",
        "",
    ]
    counts = {key: sum(1 for f in doc["findings"] if _section(f) == key) for key, _, _ in SECTIONS}
    out += ["## Overview", ""] + [f"- {title}: **{counts[key]}**" for key, title, _ in SECTIONS]
    out.append(f"- Suggested tests: **{len(doc['suggested_tests'])}**")
    if s["ai_dropped"]:
        dropped = ", ".join(f"{n} {reason}" for reason, n in sorted(s["ai_dropped"].items()))
        out.append(f"- Model suggestions discarded by the validator: {_md_text(dropped)}")
    if s["summary"]:
        out += ["", "## Change summary (AI, unverified)", "", _md_text(s["summary"])]
    out += [
        "",
        "## Tool runs",
        "",
        "| Tool | Version | Status | Exit | Time | Command |",
        "|---|---|---|---|---|---|",
    ]
    for t in doc["tool_runs"]:
        cmd = " && ".join(" ".join(a) for a in t["argv"]) or (t["skip_reason"] or "")
        out.append(
            f"| {t['tool']} | {t['version'] or '—'} | {t['status']} | "
            f"{t['exit_code'] if t['exit_code'] is not None else '—'} | "
            f"{t['duration_ms']} ms | `{_md_text(cmd)}` |"
        )
    for key, title, blurb in SECTIONS:
        items = _sorted([f for f in doc["findings"] if _section(f) == key])
        out += ["", f"## {title} ({len(items)})", "", blurb, ""]
        if key == "confirmed":
            out += _md_failures(items)
            continue
        for f in items:
            out += _md_finding(f)
    if doc["suggested_tests"]:
        out += [
            "",
            f"## Suggested tests ({len(doc['suggested_tests'])})",
            "",
            "Suggestions only: not written to the repository and not run.",
            "",
        ]
        for t in doc["suggested_tests"]:
            tgt = t["target"]
            where = f"{tgt['path']}:{tgt['start_line']}" if tgt["path"] else "repository-level"
            out += [
                f"### {_md_text(t['title'])}",
                "",
                f"*{t['kind']} test for `{_md_text(where)}`* — decision: {t['decision']['status']}",
                "",
                _md_text(t["rationale"]),
                "",
                _fence(t["code"], t["language"]),
                "",
            ]
    if s["baseline_scan_id"]:
        new = sum(1 for f in doc["findings"] if f["baseline_status"] == "new")
        same = sum(1 for f in doc["findings"] if f["baseline_status"] == "unchanged")
        out += [
            "",
            f"## Compared with scan {s['baseline_scan_id']}",
            "",
            f"- New: {new}",
            f"- Unchanged: {same}",
            f"- Fixed (in the baseline, gone now): {len(doc['fixed_since_baseline'])}",
        ]
        out += [f"  - {_md_text(x)}" for x in doc["fixed_since_baseline"]]
    if doc["files"]["skipped"]:
        out += ["", "## Skipped files", "", "| Path | Reason |", "|---|---|"]
        out += [
            f"| {_md_text(x['path'])} | {x['reason']}"
            + (f" ({_md_text(x['detail'])})" if x["detail"] else "")
            + " |"
            for x in doc["files"]["skipped"]
        ]
    return "\n".join(out).rstrip() + "\n"


def _md_failures(items: list[dict[str, Any]]) -> list[str]:
    if not items:
        return ["None."]
    out = ["| Test | Location | Likely cause | Reproduce |", "|---|---|---|---|"]
    for f in items:
        out.append(
            f"| {_md_text(f['title'])} | `{_loc(f)}` | "
            f"{_md_text(f['extra'].get('likely_cause', ''))} | "
            f"`{_md_text(f['reproduction'])}` |"
        )
    out.append("")
    for f in items:
        if f["explanation"]:
            out += [f"**{_md_text(f['title'])}**", "", _fence(f["explanation"]), ""]
    return out


def _md_finding(f: dict[str, Any]) -> list[str]:
    tags = [f["severity"], f"confidence {f['confidence']}", f["category"]]
    if f["baseline_status"]:
        tags.append(f["baseline_status"])
    tags += [t for t in f["flags"] if t in ("in_change", "near_change", "pre_existing")]
    if "claimed_confirmed" in f["flags"]:
        tags.append("model claimed confirmed (ignored)")
    out = [
        f"### {_md_text(f['title'])}",
        "",
        f"`{_loc(f)}` · `{f['rule_id']}` · {' · '.join(tags)} · decision: "
        f"{f['decision']['status']}",
        "",
    ]
    if f["explanation"]:
        out += [_md_text(f["explanation"]), ""]
    if f["evidence"]:
        out += [_fence(f["evidence"]), ""]
    if f["impact"]:
        out += [f"**Impact:** {_md_text(f['impact'])}", ""]
    if f["reproduction"]:
        out += [f"**How to reproduce:** {_md_text(f['reproduction'])}", ""]
    also = f["extra"].get("also_matched_rules")
    if also:
        out += [f"Also matched built-in rule(s): {', '.join(also)}.", ""]
    return out


# --- HTML ---------------------------------------------------------------------------------------

_CSS = """body{font:15px/1.5 system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;
color:#1b1f24}table{border-collapse:collapse;width:100%;margin:.5rem 0}td,th{
border:1px solid #d0d7de;padding:.3rem .5rem;text-align:left;vertical-align:top}
pre{background:#f6f8fa;padding:.6rem;
overflow:auto;border-radius:6px}.f{border:1px solid #d0d7de;border-radius:8px;padding:.6rem 1rem;
margin:.7rem 0}.tag{display:inline-block;border:1px solid currentColor;border-radius:999px;
padding:0 .45rem;font-size:.8rem;margin-right:.25rem}.high,.critical{color:#b42318}
.medium{color:#9a6700}.low,.info{color:#57606a}.note{background:#fff8c5;padding:.6rem 1rem;
border-radius:6px}code{font-size:.9em}"""


def to_html(doc: dict[str, Any]) -> str:
    e = html.escape
    s = doc["scan"]
    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; "
        "style-src 'unsafe-inline'\">",
        f"<title>Review report — scan {s['id']}</title><style>{_CSS}</style></head><body>",
        f"<h1>Review report — scan {s['id']}</h1><table>",
    ]
    parts += [f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>" for k, v in _summary_rows(doc)]
    parts.append(
        "</table><p class='note'>revagent never changes, commits, pushes, approves or "
        "merges code. AI suggestions require human review.</p>"
    )
    if s["summary"]:
        parts.append(f"<h2>Change summary (AI, unverified)</h2><p>{e(s['summary'])}</p>")
    parts.append(
        "<h2>Tool runs</h2><table><tr><th>Tool</th><th>Version</th><th>Status</th>"
        "<th>Command</th></tr>"
    )
    for t in doc["tool_runs"]:
        cmd = " && ".join(" ".join(a) for a in t["argv"]) or (t["skip_reason"] or "")
        parts.append(
            f"<tr><td>{e(t['tool'])}</td><td>{e(t['version'] or '—')}</td>"
            f"<td>{e(t['status'])}</td><td><code>{e(cmd)}</code></td></tr>"
        )
    parts.append("</table>")
    for key, title, blurb in SECTIONS:
        items = _sorted([f for f in doc["findings"] if _section(f) == key])
        parts.append(f"<h2>{e(title)} ({len(items)})</h2><p>{e(blurb.replace('**', ''))}</p>")
        for f in items:
            parts.append(
                f"<div class='f'><strong>{e(f['title'])}</strong><br>"
                f"<code>{e(_loc(f))}</code> <code>{e(f['rule_id'])}</code> "
                f"<span class='tag {e(f['severity'])}'>{e(f['severity'])}</span>"
                f"<span class='tag'>confidence {e(f['confidence'])}</span>"
                f"<span class='tag'>decision: {e(f['decision']['status'])}</span>"
                + (f"<p>{e(f['explanation'])}</p>" if f["explanation"] else "")
                + (f"<pre>{e(f['evidence'])}</pre>" if f["evidence"] else "")
                + (f"<p><b>Impact:</b> {e(f['impact'])}</p>" if f["impact"] else "")
                + (f"<p><b>Reproduce:</b> {e(f['reproduction'])}</p>" if f["reproduction"] else "")
                + "</div>"
            )
    if doc["suggested_tests"]:
        parts.append("<h2>Suggested tests</h2><p>Suggestions only: not written and not run.</p>")
        for t in doc["suggested_tests"]:
            parts.append(
                f"<div class='f'><strong>{e(t['title'])}</strong> "
                f"<span class='tag'>{e(t['kind'])}</span><p>{e(t['rationale'])}</p>"
                f"<pre>{e(t['code'])}</pre></div>"
            )
    if doc["files"]["skipped"]:
        parts.append("<h2>Skipped files</h2><table><tr><th>Path</th><th>Reason</th></tr>")
        parts += [
            f"<tr><td>{e(x['path'])}</td><td>{e(x['reason'])}</td></tr>"
            for x in doc["files"]["skipped"]
        ]
        parts.append("</table>")
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"


# --- JSON / SARIF -------------------------------------------------------------------------------


def to_json(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=2, sort_keys=False, default=str) + "\n"


def to_sarif(doc: dict[str, Any]) -> str:
    runs = []
    for key, title, _ in SECTIONS[1:]:  # one run per kind; confirmed failures are tool findings
        items = [f for f in doc["findings"] if f["kind"] == key]
        if not items:
            continue
        rules: dict[str, dict[str, Any]] = {}
        results = []
        for f in items:
            rules.setdefault(
                f["rule_id"],
                {
                    "id": f["rule_id"],
                    "shortDescription": {"text": f["title"][:200]},
                    "properties": {"category": f["category"]},
                },
            )
            res: dict[str, Any] = {
                "ruleId": f["rule_id"],
                "level": SARIF_LEVEL.get(f["severity"], "note"),
                "message": {
                    "text": (f["title"] + (". " + f["explanation"] if f["explanation"] else ""))[
                        :2000
                    ]
                },
                "partialFingerprints": {"revagent/v1": f["fingerprint"]},
                "properties": {
                    "kind": f["kind"],
                    "confidence": f["confidence"],
                    "confirmed": f["confirmed"],
                    "decision": f["decision"]["status"],
                },
            }
            loc = f["location"]
            if loc["path"]:
                region = {"startLine": loc["start_line"]} if loc["start_line"] else None
                if region and loc["end_line"]:
                    region["endLine"] = loc["end_line"]
                phys: dict[str, Any] = {"artifactLocation": {"uri": loc["path"]}}
                if region:
                    phys["region"] = region
                res["locations"] = [{"physicalLocation": phys}]
            results.append(res)
        runs.append(
            {
                "tool": {
                    "driver": {
                        "name": f"revagent-{key}",
                        "version": doc["generator"]["version"],
                        "informationUri": "https://github.com/olapuwarmanikanth-dev/ai-code-review-testing-agent",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {"section": title},
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
    }
    return json.dumps(sarif, indent=2) + "\n"


RENDERERS = {"md": to_markdown, "html": to_html, "json": to_json, "sarif": to_sarif}
