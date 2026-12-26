"""Automatic fixes for findings with one clear solution.

A fix changes only the text of the affected call, so comments and formatting stay as they are. Afterwards the new file
is analyzed again. A fix is only offered when the finding is gone and no new finding appeared.
"""

import ast
import difflib
from collections.abc import Callable
from dataclasses import dataclass


@dataclass(frozen=True)
class Change:
    start: int  # position in bytes, because ast counts bytes and not characters
    end: int
    text: str


class Source:
    """Turns the line and column of an ast node into a position in the file."""

    def __init__(self, content: str) -> None:
        self.data = content.encode()
        self.tree = ast.parse(content)
        self.line_starts = [0]
        for line in self.data.splitlines(keepends=True):
            self.line_starts.append(self.line_starts[-1] + len(line))

    def start(self, node: ast.AST) -> int:
        return self.line_starts[node.lineno - 1] + node.col_offset

    def end(self, node: ast.AST) -> int:
        return self.line_starts[node.end_lineno - 1] + node.end_col_offset

    def replace(self, node: ast.AST, text: str) -> Change:
        return Change(self.start(node), self.end(node), text)

    def set_keywords(self, call: ast.Call, **values: str) -> list[Change]:
        """Adds ``name=value`` to a call, or replaces the value when the name is already there."""
        changes, new = [], []
        for name, value in values.items():
            old = next((k.value for k in call.keywords if k.arg == name), None)
            if old is None:
                new.append(f"{name}={value}")
            elif ast.unparse(old) != value:
                changes.append(self.replace(old, value))
        if new:
            parts = [*call.args, *(keyword.value for keyword in call.keywords)]
            position = max((self.end(part) for part in parts), default=self.end(call) - 1)
            changes.append(Change(position, position, (", " if parts else "") + ", ".join(new)))
        return changes


def nodes_at(source: Source, line: int, kind: type) -> list:
    return [
        n for n in ast.walk(source.tree) if isinstance(n, kind) and getattr(n, "lineno", 0) == line
    ]


def calls(source: Source, line: int, *names: str) -> list[ast.Call]:
    """Calls in this line whose name ends with one of ``names``."""
    found = [(n, ast.unparse(n.func)) for n in nodes_at(source, line, ast.Call)]
    return [node for node, name in found if name.rpartition(".")[2] in names]


def fix_yaml(source: Source, line: int) -> list[Change]:
    changes = []
    for call in calls(source, line, "load", "load_all"):
        if ast.unparse(call.func).startswith("yaml.") and call.args:
            name = ast.unparse(call.func).replace("load", "safe_load", 1)
            changes.append(source.replace(call, f"{name}({ast.unparse(call.args[0])})"))
    return changes


def fix_weak_hash(source: Source, line: int) -> list[Change]:
    return [
        Change(source.end(c.func) - len(c.func.attr), source.end(c.func), "sha256")
        for c in calls(source, line, "md5", "sha1")
        if isinstance(c.func, ast.Attribute)
    ]


def fix_certificate_check(source: Source, line: int) -> list[Change]:
    found = [k for c in nodes_at(source, line, ast.Call) for k in c.keywords if k.arg == "verify"]
    return [source.replace(k.value, "True") for k in found if ast.unparse(k.value) == "False"]


def fix_debug(source: Source, line: int) -> list[Change]:
    return [
        c for call in calls(source, line, "run") for c in source.set_keywords(call, debug="False")
    ]


def fix_cookie(source: Source, line: int) -> list[Change]:
    found = calls(source, line, "set_cookie")
    return [c for call in found for c in source.set_keywords(call, secure="True", httponly="True")]


def fix_timeout(source: Source, line: int) -> list[Change]:
    found = calls(
        source, line, "get", "post", "put", "patch", "delete", "head", "options", "request"
    )
    found = [call for call in found if ast.unparse(call.func).startswith("requests.")]
    return [c for call in found for c in source.set_keywords(call, timeout="10")]


def fix_bare_except(source: Source, line: int) -> list[Change]:
    found = [h for h in nodes_at(source, line, ast.ExceptHandler) if h.type is None]
    return [
        Change(source.start(h), source.start(h) + len("except"), "except Exception") for h in found
    ]


def fix_none_comparison(source: Source, line: int) -> list[Change]:
    changes = []
    for node in nodes_at(source, line, ast.Compare):
        if len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
            left, right = ast.unparse(node.left), ast.unparse(node.comparators[0])
            value = left if right == "None" else right
            operator = "is" if isinstance(node.ops[0], ast.Eq) else "is not"
            if "None" in (left, right):
                changes.append(source.replace(node, f"{value} {operator} None"))
    return changes


def fix_literal_comparison(source: Source, line: int) -> list[Change]:
    changes = []
    for node in nodes_at(source, line, ast.Compare):
        if len(node.ops) == 1 and isinstance(node.ops[0], (ast.Is, ast.IsNot)):
            operator = "==" if isinstance(node.ops[0], ast.Is) else "!="
            left, right = ast.unparse(node.left), ast.unparse(node.comparators[0])
            changes.append(source.replace(node, f"{left} {operator} {right}"))
    return changes


def fix_mutable_default(source: Source, line: int) -> list[Change]:
    """``def f(items=[])`` becomes ``items=None`` and a line that creates a new list."""
    functions = [
        n for n in ast.walk(source.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    for fn in functions:
        names = [*fn.args.posonlyargs, *fn.args.args]
        pairs = list(zip(reversed(names), reversed(fn.args.defaults), strict=False))
        pairs += [(a, d) for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults, strict=True) if d]
        bad = [
            (a, d)
            for a, d in pairs
            if d.lineno == line and isinstance(d, (ast.List, ast.Dict, ast.Set, ast.Call))
        ]
        body = fn.body[1:] if ast.get_docstring(fn) and len(fn.body) > 1 else fn.body
        if not bad or body[0].lineno == fn.lineno:
            continue
        indent = " " * body[0].col_offset
        lines = [
            f"{a.arg} = {ast.unparse(d)} if {a.arg} is None else {a.arg}\n{indent}"
            for a, d in reversed(bad)
        ]
        position = source.start(body[0])
        return [
            *(source.replace(d, "None") for _, d in bad),
            Change(position, position, "".join(lines)),
        ]
    return []


def fix_assert(source: Source, line: int) -> list[Change]:
    found = [n for n in nodes_at(source, line, ast.Assert) if isinstance(n.test, ast.Tuple)]
    return [
        source.replace(n.test, ", ".join(ast.unparse(part) for part in n.test.elts)) for n in found
    ]


FIXES: dict[str, Callable[[Source, int], list[Change]]] = {
    "CG105": fix_yaml,
    "CG106": fix_weak_hash,
    "CG107": fix_certificate_check,
    "CG109": fix_debug,
    "CG115": fix_cookie,
    "CG201": fix_mutable_default,
    "CG202": fix_bare_except,
    "CG204": fix_literal_comparison,
    "CG208": fix_timeout,
    "CG210": fix_assert,
    "CG306": fix_none_comparison,
}


def apply_changes(data: bytes, changes: list[Change]) -> str:
    for change in sorted(
        changes, key=lambda c: c.start, reverse=True
    ):  # from the end, so positions stay correct
        data = data[: change.start] + change.text.encode() + data[change.end :]
    return data.decode()


def fix_finding(
    content: str, rule_id: str, line: int, count: Callable[[str], dict[str, int] | None]
) -> str | None:
    """Returns the fixed file, or None. ``count`` analyzes a file and returns how often each rule is found."""
    if rule_id not in FIXES:
        return None
    source = Source(content)
    changes = FIXES[rule_id](source, line)
    if not changes:
        return None
    fixed = apply_changes(source.data, changes)
    before, after = count(content), count(fixed)
    if before is None or after is None or after.get(rule_id, 0) >= before.get(rule_id, 0):
        return None
    if any(number > before.get(rule, 0) for rule, number in after.items()):
        return None
    return fixed


def make_patch(path: str, before: str, after: str) -> str:
    """The difference in the format of Git, so ``git apply`` can use it."""
    lines = []
    for line in difflib.unified_diff(
        before.splitlines(keepends=True), after.splitlines(keepends=True), f"a/{path}", f"b/{path}"
    ):
        lines.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return f"diff --git a/{path} b/{path}\n" + "".join(lines) if lines else ""
