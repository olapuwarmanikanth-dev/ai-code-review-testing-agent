from __future__ import annotations

import pytest
from conftest import SAMPLES

from revagent.diff import DiffError, parse_diff

GIT_DIFF = """diff --git a/app/x.py b/app/x.py
index 1111111..2222222 100644
--- a/app/x.py
+++ b/app/x.py
@@ -1,4 +1,5 @@
 import os
--- this removed line starts with three dashes
+++ this added line starts with three pluses
+x = 1
 def f():
     return 1
diff --git a/new.py b/new.py
new file mode 100644
--- /dev/null
+++ b/new.py
@@ -0,0 +1,2 @@
+a = 1
+b = 2
\\ No newline at end of file
diff --git a/gone.py b/gone.py
deleted file mode 100644
--- a/gone.py
+++ /dev/null
@@ -1 +0,0 @@
-z = 0
diff --git a/old_name.py b/new_name.py
similarity index 100%
rename from old_name.py
rename to new_name.py
"""


def test_git_diff_line_numbers_and_statuses() -> None:
    d = parse_diff(GIT_DIFF)
    files = d.by_path()
    assert set(files) == {"app/x.py", "new.py", "gone.py", "new_name.py"}
    x = files["app/x.py"]
    assert x.status == "modified"
    assert x.added == {2: "++ this added line starts with three pluses", 3: "x = 1"}
    assert x.removed == {2: "-- this removed line starts with three dashes"}
    assert files["new.py"].status == "added" and files["new.py"].added == {1: "a = 1", 2: "b = 2"}
    assert files["gone.py"].status == "deleted" and files["gone.py"].removed == {1: "z = 0"}
    assert files["new_name.py"].status == "renamed"
    assert files["new_name.py"].old_path == "old_name.py"
    assert len(d.sha256) == 64


def test_plain_unified_diff_without_git_header() -> None:
    text = "--- a.py\t2026-01-01\n+++ a.py\t2026-01-02\n@@ -1,2 +1,2 @@\n x\n-y\n+z\n"
    d = parse_diff(text)
    assert d.files[0].path == "a.py" and d.files[0].added == {2: "z"}


def test_sample_patch_points_at_the_eval_line() -> None:
    d = parse_diff((SAMPLES / "shopcart-gift-card.patch").read_text("utf-8"))
    pricing = d.by_path()["shopcart/pricing.py"]
    assert "eval(" in pricing.added[48]
    assert 48 in pricing.context_lines()


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("hello\nworld\n", "no file sections"),
        ("--- a.py\n+++ a.py\n@@ -1,3 +1,3 @@\n x\n", "truncated"),
        ("--- a.py\n+++ a.py\n@@ -1,1 +1,1 @@\n?bad\n", "unexpected line"),
    ],
)
def test_malformed_diffs_are_rejected(text: str, message: str) -> None:
    with pytest.raises(DiffError, match=message):
        parse_diff(text)


def test_size_limit() -> None:
    with pytest.raises(DiffError, match="limit"):
        parse_diff(GIT_DIFF, max_bytes=100)


def test_empty_diff_is_empty() -> None:
    assert parse_diff("").files == []
