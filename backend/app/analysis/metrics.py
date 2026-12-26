"""Static metrics for Python functions.

This module is imported by BOTH the training pipeline (``ml/mine.py``) and the
live scanner, so a feature always means the same thing in training and serving.
The code under analysis is only ever parsed, never imported or executed.
"""

from __future__ import annotations

import ast
import math
from collections.abc import Iterator
from dataclasses import dataclass

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef

FEATURE_NAMES: tuple[str, ...] = (
    "loc",
    "sloc",
    "comment_ratio",
    "cyclomatic",
    "cognitive",
    "max_nesting",
    "n_params",
    "n_defaults",
    "n_returns",
    "n_raises",
    "n_try",
    "n_loops",
    "n_bool_ops",
    "n_compares",
    "n_calls",
    "n_unique_calls",
    "n_assigns",
    "n_attributes",
    "n_literals",
    "n_nested_functions",
    "n_decorators",
    "n_self_writes",
    "halstead_volume",
    "halstead_difficulty",
    "has_docstring",
    "is_method",
    "is_async",
    "file_loc",
    "file_functions",
    "file_imports",
)

_NESTING = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith, ast.Match)
_LOOPS = (ast.For, ast.AsyncFor, ast.While, ast.comprehension)


@dataclass(frozen=True, slots=True)
class FunctionMetrics:
    qualname: str
    start_line: int
    end_line: int
    features: dict[str, float]


def iter_functions(tree: ast.AST) -> Iterator[tuple[str, FunctionNode, bool]]:
    """Yield ``(qualified_name, node, is_method)`` for every function in the tree."""
    stack: list[tuple[ast.AST, str, bool]] = [(tree, "", False)]
    while stack:
        node, prefix, in_class = stack.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = f"{prefix}{child.name}"
                yield name, child, in_class
                stack.append((child, f"{name}.", False))
            elif isinstance(child, ast.ClassDef):
                stack.append((child, f"{prefix}{child.name}.", True))
            else:
                stack.append((child, prefix, in_class))


class _Counter:
    """Single-pass collector for everything we need from one function body."""

    def __init__(self) -> None:
        self.cyclomatic = 1
        self.cognitive = 0
        self.max_nesting = 0
        self.returns = self.raises = self.tries = self.loops = 0
        self.bool_ops = self.compares = self.calls = self.assigns = 0
        self.attributes = self.literals = self.nested = self.self_writes = 0
        self.call_names: set[str] = set()
        self.operators: dict[str, int] = {}
        self.operands: dict[str, int] = {}

    def _operator(self, name: str) -> None:
        self.operators[name] = self.operators.get(name, 0) + 1

    def _operand(self, name: str) -> None:
        self.operands[name] = self.operands.get(name, 0) + 1

    def walk(self, body: list[ast.stmt]) -> None:
        stack: list[tuple[ast.AST, int]] = [(stmt, 0) for stmt in body]
        while stack:
            node, depth = stack.pop()
            self._visit(node, depth)
            child_depth = depth + 1 if isinstance(node, _NESTING) else depth
            self.max_nesting = max(self.max_nesting, child_depth)
            is_elif_host = isinstance(node, ast.If) and len(node.orelse) == 1
            for child in ast.iter_child_nodes(node):
                # ``elif`` is an If nested in orelse; it must not add nesting depth.
                if is_elif_host and child is node.orelse[0] and isinstance(child, ast.If):
                    stack.append((child, depth))
                else:
                    stack.append((child, child_depth))

    def _visit(self, node: ast.AST, depth: int) -> None:
        if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While)):
            self.cyclomatic += 1
            self.cognitive += 1 + depth
            self._operator(type(node).__name__)
        elif isinstance(node, ast.ExceptHandler):
            self.cyclomatic += 1
            self.cognitive += 1 + depth
        elif isinstance(node, (ast.IfExp, ast.Assert, ast.match_case)):
            self.cyclomatic += 1
        elif isinstance(node, ast.comprehension):
            self.cyclomatic += 1 + len(node.ifs)
        elif isinstance(node, ast.BoolOp):
            extra = len(node.values) - 1
            self.cyclomatic += extra
            self.cognitive += 1
            self.bool_ops += extra
            self._operator(type(node.op).__name__)

        if isinstance(node, _LOOPS):
            self.loops += 1
        elif isinstance(node, ast.Try):
            self.tries += 1
        elif isinstance(node, ast.Return):
            self.returns += 1
            self._operator("return")
        elif isinstance(node, ast.Raise):
            self.raises += 1
            self._operator("raise")
        elif isinstance(node, ast.Compare):
            self.compares += len(node.ops)
            for op in node.ops:
                self._operator(type(op).__name__)
        elif isinstance(node, (ast.BinOp, ast.UnaryOp)):
            self._operator(type(node.op).__name__)
        elif isinstance(node, ast.Call):
            self.calls += 1
            self._operator("call")
            func = node.func
            if isinstance(func, ast.Name):
                self.call_names.add(func.id)
            elif isinstance(func, ast.Attribute):
                self.call_names.add(func.attr)
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.NamedExpr)):
            self.assigns += 1
            self._operator("=")
        elif isinstance(node, ast.Attribute):
            self.attributes += 1
            self._operator(".")
            self._operand(node.attr)
            if (
                isinstance(node.ctx, ast.Store)
                and isinstance(node.value, ast.Name)
                and node.value.id == "self"
            ):
                self.self_writes += 1
        elif isinstance(node, ast.Name):
            self._operand(node.id)
        elif isinstance(node, ast.Constant):
            self.literals += 1
            self._operand(repr(node.value)[:80])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            self.nested += 1

    def halstead(self) -> tuple[float, float]:
        n1, n2 = len(self.operators), len(self.operands)
        total1, total2 = sum(self.operators.values()), sum(self.operands.values())
        if n1 + n2 < 2 or n2 == 0:
            return 0.0, 0.0
        volume = (total1 + total2) * math.log2(n1 + n2)
        difficulty = (n1 / 2) * (total2 / n2)
        return volume, difficulty


def analyze_functions(tree: ast.Module, source: str) -> list[FunctionMetrics]:
    lines = source.splitlines()
    stripped = [line.strip() for line in lines]
    functions = list(iter_functions(tree))
    imports = sum(isinstance(n, (ast.Import, ast.ImportFrom)) for n in ast.walk(tree))

    results = []
    for qualname, node, is_method in functions:
        start, end = node.lineno, node.end_lineno or node.lineno
        body_lines = stripped[start - 1 : end]
        comments = sum(line.startswith("#") for line in body_lines)
        blanks = sum(not line for line in body_lines)

        docstring = ast.get_docstring(node, clean=False)
        # The docstring is documentation, not logic: keep it out of the counters.
        body = node.body[1:] if docstring is not None else node.body
        counter = _Counter()
        counter.walk(body)
        volume, difficulty = counter.halstead()

        args = node.args
        n_params = len(args.posonlyargs) + len(args.args) + len(args.kwonlyargs)
        n_params += (args.vararg is not None) + (args.kwarg is not None)
        if is_method and args.args and args.args[0].arg in ("self", "cls"):
            n_params -= 1
        loc = end - start + 1

        values: dict[str, float] = {
            "loc": loc,
            "sloc": max(loc - comments - blanks, 1),
            "comment_ratio": comments / loc,
            "cyclomatic": counter.cyclomatic,
            "cognitive": counter.cognitive,
            "max_nesting": counter.max_nesting,
            "n_params": n_params,
            "n_defaults": len(args.defaults) + sum(d is not None for d in args.kw_defaults),
            "n_returns": counter.returns,
            "n_raises": counter.raises,
            "n_try": counter.tries,
            "n_loops": counter.loops,
            "n_bool_ops": counter.bool_ops,
            "n_compares": counter.compares,
            "n_calls": counter.calls,
            "n_unique_calls": len(counter.call_names),
            "n_assigns": counter.assigns,
            "n_attributes": counter.attributes,
            "n_literals": counter.literals,
            "n_nested_functions": counter.nested,
            "n_decorators": len(node.decorator_list),
            "n_self_writes": counter.self_writes,
            "halstead_volume": round(volume, 2),
            "halstead_difficulty": round(difficulty, 2),
            "has_docstring": int(docstring is not None),
            "is_method": int(is_method),
            "is_async": int(isinstance(node, ast.AsyncFunctionDef)),
            "file_loc": len(lines),
            "file_functions": len(functions),
            "file_imports": imports,
        }
        results.append(FunctionMetrics(qualname, start, end, values))
    results.sort(key=lambda f: f.start_line)
    return results
