"""Secret redaction for code excerpts, tool output, reports and model input.

Only secret-shaped text is masked here (not emails or numbers), so code stays readable and line
evidence still matches the redacted file text.
"""

from __future__ import annotations

import re

MASK = "[REDACTED]"

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"
        ),
        "-----BEGIN PRIVATE KEY----- " + MASK,
    ),
    (re.compile(r"(?i)\bbearer\s+[a-z0-9._\-]{8,}"), "Bearer " + MASK),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), MASK),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), MASK),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}"), MASK),
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), MASK),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), MASK),
    # name = "value" / name: 'value' for secret-looking names; the value is masked.
    (
        re.compile(
            r"(?i)\b([a-z0-9_]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)"
            r"[a-z0-9_]*)(\s*[:=]\s*)([\"'])([^\"'\n]{4,})\3"
        ),
        r"\1\2\3" + MASK + r"\3",
    ),
]


def redact(text: str) -> str:
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


def contains_secret(text: str) -> bool:
    return redact(text) != text
