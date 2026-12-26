"""Calculates values that are already known without running the code.

It lets the data flow analysis skip branches that can never run, for example ``if DEBUG and ...``
with ``DEBUG = False``.
"""

import ast
import operator

UNKNOWN = object()
OPERATORS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod, ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
    ast.Gt: operator.gt, ast.GtE: operator.ge, ast.Is: operator.is_, ast.IsNot: operator.is_not,
    ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b,
}  # fmt: skip


def value_of(node: ast.expr | None, known: dict[str, object]) -> object:
    """The value of an expression, or UNKNOWN. ``known`` has the values of variables."""
    try:
        match node:
            case ast.Constant():
                return node.value
            case ast.Name():
                return known.get(node.id, UNKNOWN)
            case ast.UnaryOp(op=ast.Not()):
                value = value_of(node.operand, known)
                return UNKNOWN if value is UNKNOWN else not value
            case ast.BinOp() if type(node.op) in OPERATORS:
                return calculate(node.op, value_of(node.left, known), value_of(node.right, known))
            case ast.Compare(ops=[op], comparators=[right]) if type(op) in OPERATORS:
                return calculate(op, value_of(node.left, known), value_of(right, known))
            case ast.BoolOp():
                values = [value_of(v, known) for v in node.values]
                decides = isinstance(
                    node.op, ast.Or
                )  # one True is enough for "or", one False for "and"
                if any(v is not UNKNOWN and bool(v) == decides for v in values):
                    return decides
                return UNKNOWN if UNKNOWN in values else not decides
            case ast.Subscript():
                text, index = value_of(node.value, known), value_of(node.slice, known)
                return text[index] if isinstance(text, str) and isinstance(index, int) else UNKNOWN
    except (TypeError, ValueError, IndexError, ZeroDivisionError):
        pass
    return UNKNOWN


def calculate(op: ast.AST, left: object, right: object) -> object:
    small = all(
        isinstance(v, (bool, int, float, type(None))) or isinstance(v, str) and len(v) < 1000
        for v in (left, right)
    )
    is_repeat = isinstance(op, ast.Mult) and (isinstance(left, str) or isinstance(right, str))
    if left is UNKNOWN or right is UNKNOWN or not small or is_repeat:
        return UNKNOWN
    return OPERATORS[type(op)](left, right)


def matching_cases(node: ast.Match, value: object) -> list[ast.match_case]:
    """The cases of a match statement that can run."""
    if value is UNKNOWN:
        return node.cases
    for case in node.cases:
        options = case.pattern.patterns if isinstance(case.pattern, ast.MatchOr) else [case.pattern]
        if case.guard or not all(
            isinstance(p, (ast.MatchValue, ast.MatchSingleton)) for p in options
        ):
            is_rest = isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None
            return [case] if is_rest and not case.guard else node.cases
        found = [p.value.value if isinstance(p, ast.MatchValue) and isinstance(p.value, ast.Constant)
                 else getattr(p, "value", None) for p in options]  # fmt: skip
        if value in found:
            return [case]
    return []
