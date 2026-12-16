"""The finding type shared by tools, static rules, coverage and AI review."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Kind = Literal["tool", "coverage", "static_rule", "ai"]
Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["high", "medium", "low"]
KINDS: tuple[Kind, ...] = ("tool", "coverage", "static_rule", "ai")
SEVERITIES: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")
CATEGORIES = (
    "bug",
    "security",
    "concurrency",
    "error-handling",
    "api-break",
    "test-failure",
    "lint",
    "type",
    "coverage",
    "style",
    "performance",
)
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    kind: Kind
    rule_id: str
    category: str
    severity: Severity
    confidence: Confidence
    title: str
    path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    evidence: str = ""
    explanation: str = ""
    impact: str = ""
    reproduction: str = ""
    confirmed: bool = False
    tool: str | None = None
    flags: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def scope(self) -> str:
        return "line" if self.path and self.start_line else "repository"

    @property
    def fingerprint(self) -> str:
        """Stable across line moves: kind, rule, path and normalised evidence text."""
        text = re.sub(r"\s+", " ", self.evidence).strip()
        raw = "|".join([self.kind, self.rule_id, self.path or "", text or self.title])
        return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["scope"] = self.scope
        d["fingerprint"] = self.fingerprint
        return d


def sort_key(f: Finding) -> tuple[int, int, str, int]:
    return (
        KINDS.index(f.kind),
        SEVERITY_RANK.get(f.severity, 9),
        f.path or "",
        f.start_line or 0,
    )


def line_excerpt(text: str, start: int, end: int | None = None, max_lines: int = 20) -> str:
    lines = text.splitlines()
    end = min(end or start, start + max_lines - 1)
    return "\n".join(lines[start - 1 : end])
