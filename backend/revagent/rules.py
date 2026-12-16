"""Built-in static rules (Python AST plus a language-agnostic secret check).

The match is deterministic; the risk is a heuristic. Findings are `kind="static_rule"`,
`confirmed=False`. Each rule lists equivalent tool codes so duplicates of a tool finding at the
same location can be dropped in favour of the tool.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath

from revagent.findings import Finding, line_excerpt
from revagent.redact import contains_secret, redact


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: str
    explanation: str
    equivalents: frozenset[str] = frozenset()


RULES = {
    r.id: r
    for r in [
        Rule(
            "RA001",
            "SQL built from a formatted string",
            "security",
            "high",
            "A query string built with an f-string, % or + can be altered by its inputs (SQL "
            "injection). Use parameters (`?` / `%s` placeholders).",
            frozenset({"bandit:B608", "ruff:S608"}),
        ),
        Rule(
            "RA002",
            "Deserialising with pickle/marshal",
            "security",
            "high",
            "Unpickling data that may come from outside runs arbitrary code. Use JSON or a "
            "schema-checked format.",
            frozenset({"bandit:B301", "bandit:B302", "ruff:S301"}),
        ),
        Rule(
            "RA003",
            "Shell command execution",
            "security",
            "high",
            "`shell=True`, `os.system` and `os.popen` pass a string to the shell; interpolated "
            "values can inject commands. Pass an argument list without a shell.",
            frozenset({"bandit:B602", "bandit:B605", "ruff:S602", "ruff:S605"}),
        ),
        Rule(
            "RA004",
            "eval/exec on a non-literal",
            "security",
            "high",
            "Evaluating a computed string runs arbitrary code.",
            frozenset({"bandit:B307", "ruff:S307", "bandit:B102", "ruff:S102"}),
        ),
        Rule(
            "RA005",
            "yaml.load without a safe loader",
            "security",
            "high",
            "`yaml.load` with the default or full loader can construct arbitrary objects. Use "
            "`yaml.safe_load`.",
            frozenset({"bandit:B506", "ruff:S506"}),
        ),
        Rule(
            "RA006",
            "HTTP call without a timeout",
            "error-handling",
            "medium",
            "Without `timeout=` a stalled server blocks the caller forever.",
            frozenset({"bandit:B113", "ruff:S113"}),
        ),
        Rule(
            "RA007",
            "Exception swallowed",
            "error-handling",
            "medium",
            "A bare `except:` (or `except Exception: pass`) hides real failures, including "
            "KeyboardInterrupt for a bare except.",
            frozenset({"ruff:E722", "bandit:B110", "ruff:S110"}),
        ),
        Rule(
            "RA008",
            "Mutable default argument",
            "bug",
            "medium",
            "The default list/dict/set is created once and shared between calls, so state leaks "
            "from one call into the next.",
            frozenset({"ruff:B006"}),
        ),
        Rule(
            "RA009",
            "Hard-coded credential",
            "security",
            "high",
            "A secret-looking name is assigned a string literal. Read secrets from the "
            "environment or a secret store. The value is redacted in this report.",
            frozenset({"bandit:B105", "bandit:B106", "ruff:S105", "ruff:S106"}),
        ),
        Rule(
            "RA010",
            "Debugger left in code",
            "bug",
            "low",
            "`breakpoint()` / `pdb.set_trace()` stops a production process.",
            frozenset({"ruff:T100"}),
        ),
        Rule(
            "RA011",
            "Secret-shaped token in a file",
            "security",
            "high",
            "Text matching a known token or private-key format. The value is redacted in this "
            "report. Rotate it if it is real.",
            frozenset(),
        ),
    ]
}

_SECRET_NAME = re.compile(r"(?i)(password|passwd|secret|token|api_?key|access_?key|private_?key)")
_PLACEHOLDER = re.compile(
    r"(?i)^(|x+|\*+|changeme|<.*>|\$\{.*\}|your[-_ ].*|example.*|dummy|test)$"
)
_HTTP_FUNCS = {"get", "post", "put", "patch", "delete", "head", "request", "options"}
_EXECUTE = {"execute", "executemany", "executescript", "raw", "text"}


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _is_formatted_str(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod | ast.Add):
        return any(
            isinstance(side, ast.Constant)
            and isinstance(side.value, str)
            or isinstance(side, ast.JoinedStr)
            for side in (node.left, node.right)
        )
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return node.func.attr == "format" and isinstance(node.func.value, ast.Constant)
    return False


def _kw(call: ast.Call, name: str) -> ast.expr | None:
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _python_rules(tree: ast.AST, is_test: bool) -> Iterator[tuple[str, ast.AST]]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            last = name.rsplit(".", 1)[-1]
            if last in _EXECUTE and node.args and _is_formatted_str(node.args[0]):
                yield "RA001", node
            if name in {
                "pickle.loads",
                "pickle.load",
                "cPickle.loads",
                "marshal.loads",
                "dill.loads",
                "pickle.Unpickler",
            }:
                yield "RA002", node
            if name.startswith("subprocess.") or name in {"Popen", "run", "call", "check_output"}:
                shell = _kw(node, "shell")
                if shell is not None and not (isinstance(shell, ast.Constant) and not shell.value):
                    yield "RA003", node
            if name in {"os.system", "os.popen"}:
                yield "RA003", node
            if (
                name in {"eval", "exec"}
                and node.args
                and not isinstance(node.args[0], ast.Constant)
            ):
                yield "RA004", node
            if name in {"yaml.load", "yaml.unsafe_load", "yaml.full_load"}:
                loader = _kw(node, "Loader")
                if name != "yaml.load" or loader is None or "Safe" not in _dotted(loader):
                    yield "RA005", node
            root = name.split(".", 1)[0]
            if (
                root in {"requests", "httpx"}
                and last in _HTTP_FUNCS
                and _kw(node, "timeout") is None
            ):
                yield "RA006", node
            if name in {"breakpoint", "pdb.set_trace", "ipdb.set_trace"}:
                yield "RA010", node
        elif isinstance(node, ast.ExceptHandler):
            swallowed = all(isinstance(s, ast.Pass) for s in node.body)
            if node.type is None or (
                swallowed and _dotted(node.type) in {"Exception", "BaseException"}
            ):
                yield "RA007", node
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            for default in [*node.args.defaults, *node.args.kw_defaults]:
                if isinstance(default, ast.List | ast.Dict | ast.Set) or (
                    isinstance(default, ast.Call)
                    and _dotted(default.func) in {"list", "dict", "set"}
                ):
                    yield "RA008", default
        elif isinstance(node, ast.Assign | ast.AnnAssign) and not is_test:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            value = node.value
            if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
                continue
            if len(value.value) < 4 or _PLACEHOLDER.match(value.value):
                continue
            for t in targets:
                tname = _dotted(t)
                if tname and _SECRET_NAME.search(tname.rsplit(".", 1)[-1]):
                    yield "RA009", node
                    break


def _make(rule_id: str, path: str, text: str, line: int, end: int | None) -> Finding:
    r = RULES[rule_id]
    return Finding(
        kind="static_rule",
        rule_id=rule_id,
        category=r.category,
        severity=r.severity,  # type: ignore[arg-type]
        confidence="medium",
        title=r.title,
        path=path,
        start_line=line,
        end_line=end or line,
        evidence=redact(line_excerpt(text, line, end)),
        explanation=r.explanation,
        extra={"equivalents": sorted(r.equivalents)},
    )


def scan_file(path: str, text: str) -> list[Finding]:
    """Run all rules on one file. Syntax errors are left to the tools; no finding is invented."""
    out: list[Finding] = []
    is_test = PurePosixPath(path).name.startswith("test_") or "/tests/" in f"/{path}"
    if path.endswith(".py"):
        try:
            tree = ast.parse(text)
        except SyntaxError:
            tree = None
        if tree is not None:
            seen: set[tuple[str, int]] = set()
            for rule_id, node in _python_rules(tree, is_test):
                line = getattr(node, "lineno", 1)
                if (rule_id, line) in seen:
                    continue
                seen.add((rule_id, line))
                out.append(_make(rule_id, path, text, line, getattr(node, "end_lineno", None)))
    flagged = {f.start_line for f in out if f.rule_id == "RA009"}
    for no, line_text in enumerate(text.splitlines(), start=1):
        if no not in flagged and contains_secret(line_text) and not _assignment_only(line_text):
            out.append(_make("RA011", path, text, no, no))
    return out


def _assignment_only(line: str) -> bool:
    """Name = "literal" lines are RA009's job in Python files; RA011 covers token formats."""
    redacted = redact(line)
    return (
        redacted.count("[REDACTED]") == 1
        and bool(re.search(r"[:=]\s*[\"']\[REDACTED\]", redacted))
        and not re.search(r"(ghp_|github_pat_|sk-|AKIA|ASIA|xox|BEGIN)", line)
    )


RuleScanner = Callable[[str, str], list[Finding]]
