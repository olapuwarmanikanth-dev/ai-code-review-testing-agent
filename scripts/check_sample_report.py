"""Check the generated sample report against the answer key (used in CI after regenerating it)."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main(report: str, key: str) -> int:
    text = Path(report).read_text(encoding="utf-8")
    answers = json.loads(Path(key).read_text(encoding="utf-8"))
    missing = []
    for item in answers["tool_findings_required"]:
        needle = f"{item['path']}:{item['line']}"
        # failing tests are listed by location; other findings show their rule id
        if needle not in text or (item["rule_id"] not in text and not item.get("confirmed")):
            missing.append(f"{item['rule_id']} {needle}")
    for item in answers["ai_true_positives"]:
        if f"{item['path']}:{item['lines'][0]}" not in text:
            missing.append(f"AI {item['path']}:{item['lines'][0]}")
    if "Confirmed failures (1)" not in text:
        missing.append("one confirmed test failure")
    if missing:
        print("missing from the sample report:", *missing, sep="\n  ")
        return 1
    print("sample report matches the answer key")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
