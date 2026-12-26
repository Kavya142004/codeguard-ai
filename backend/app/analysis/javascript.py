"""JavaScript and TypeScript: functions with their size and complexity, and findings.

Python has a parser for its own code (``ast``). For JavaScript we use tree-sitter, the parser that editors like Neovim
use. A node has a ``type``, named parts (``child_by_field_name``) and children. The rules are the same as for Python
where the problem is the same, so the two languages share the rule catalogue.
"""

import re
from collections.abc import Iterator
from pathlib import PurePosixPath

import tree_sitter_javascript
import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

from app.analysis.metrics import FunctionMetrics
from app.analysis.rules import RULES, TOKENISH, RawFinding, RuleEngine, is_secret

LANGUAGES = {
    ".js": Language(tree_sitter_javascript.language()),
    ".ts": Language(tree_sitter_typescript.language_typescript()),
    ".tsx": Language(tree_sitter_typescript.language_tsx()),
}
LANGUAGES |= dict.fromkeys((".jsx", ".mjs", ".cjs"), LANGUAGES[".js"])

FUNCTIONS = {"function_declaration", "function_expression", "arrow_function", "method_definition",
             "generator_function_declaration", "generator_function"}  # fmt: skip
BRANCHES = {"if_statement", "for_statement", "for_in_statement", "while_statement", "do_statement", "catch_clause",
            "ternary_expression", "switch_case"}  # fmt: skip
NESTING = {"if_statement", "for_statement", "for_in_statement", "while_statement", "do_statement", "try_statement",
           "switch_statement"}  # fmt: skip
SQL = re.compile(
    r"\s*(select\b.+\bfrom|insert\s+into|update\b.+\bset|delete\s+from)\b", re.I | re.S
)
SHELL = {"exec", "execSync", "child_process.exec", "child_process.execSync"}


def text(node: Node | None) -> str:
    return node.text.decode("utf-8", "replace") if node else ""


def walk(node: Node) -> Iterator[Node]:
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def is_dynamic(node: Node) -> bool:
    """A text that contains a value: `...${name}` or "..." + name."""
    if node.type == "template_string":
        return any(child.type == "template_substitution" for child in node.children)
    if node.type == "binary_expression":
        return any(part.type not in ("string", "number", "+") for part in node.children)
    return node.type not in ("string", "number", "true", "false", "null", "undefined")


class JavaScriptAnalysis:
    def __init__(self, path: str, content: str) -> None:
        self.source = content.encode()
        self.lines = content.splitlines()
        self.root = Parser(LANGUAGES[PurePosixPath(path).suffix]).parse(self.source).root_node
        self.findings: list[RawFinding] = []

    # ---- functions

    def functions(self) -> list[FunctionMetrics]:
        found = [self.measure(node) for node in walk(self.root) if node.type in FUNCTIONS]
        return sorted((f for f in found if f), key=lambda f: f.start_line)

    def name_of(self, node: Node) -> str:
        """``const save = () => {}`` has its name one level higher."""
        name = node.child_by_field_name("name")
        if (
            name is None
            and node.parent
            and node.parent.type in ("variable_declarator", "pair", "public_field_definition")
        ):
            name = node.parent.child_by_field_name("name") or node.parent.child_by_field_name("key")
        if node.type == "method_definition":
            owner = (
                node.parent.parent.child_by_field_name("name")
                if node.parent and node.parent.parent
                else None
            )
            return f"{text(owner)}.{text(name)}" if owner else text(name)
        return text(name)

    def measure(self, node: Node) -> FunctionMetrics | None:
        name = self.name_of(node)
        if not name:  # small callbacks belong to the function around them
            return None
        complexity, nesting = 1, 0
        stack = [(child, 0) for child in node.children]
        while stack:
            current, depth = stack.pop()
            if current.type in FUNCTIONS and self.name_of(current):
                continue
            operator = (
                current.child_by_field_name("operator")
                if current.type == "binary_expression"
                else None
            )
            complexity += current.type in BRANCHES or text(operator) in ("&&", "||", "??")
            is_else_if = current.type == "if_statement" and current.parent.type == "else_clause"
            inside = depth + (current.type in NESTING and not is_else_if)
            nesting = max(nesting, inside)
            stack.extend((child, inside) for child in current.children)
        start, end = node.start_point.row + 1, node.end_point.row + 1
        code = [line.strip() for line in self.lines[start - 1 : end]]
        parameters = node.child_by_field_name("parameters")
        features = {
            "cyclomatic": complexity,
            "max_nesting": nesting,
            "sloc": max(
                sum(bool(line) and not line.startswith(("//", "/*", "*")) for line in code), 1
            ),
            "n_params": parameters.named_child_count if parameters else 1,
        }
        return FunctionMetrics(name, start, end, features)

    # ---- findings

    def run(self, functions: list[FunctionMetrics]) -> list[RawFinding]:
        for node in walk(self.root):
            check = getattr(self, f"check_{node.type}", None)
            if check:
                check(node)
        self.findings += RuleEngine.size_findings(functions)
        return RuleEngine.without_ignored(self.findings, self.lines)

    def add(self, rule_id: str, node: Node, message: str, symbol: str = "") -> None:
        line, column = node.start_point.row + 1, node.start_point.column + 1
        self.findings.append(
            RawFinding(RULES[rule_id], line, column, node.end_point.row + 1, message, symbol)
        )

    def check_call_expression(self, node: Node) -> None:
        name = text(node.child_by_field_name("function"))
        arguments = node.child_by_field_name("arguments")
        values = arguments.named_children if arguments and arguments.type == "arguments" else []
        method = name.rpartition(".")[2]
        first = values[0] if values else None
        if first is None:
            return
        if name == "eval" and is_dynamic(first):
            self.add("CG101", node, "eval() is called with a value that can change.", name)
        if name in SHELL and is_dynamic(first):
            self.add("CG102", node, f"{name}() runs a dynamic text in the shell.", name)
        if (
            method in ("query", "execute", "raw")
            and is_dynamic(first)
            and SQL.match(text(first).lstrip("`'\""))
        ):
            self.add("CG103", node, "The SQL statement is built from a dynamic text.", method)
        if name.endswith("createHash") and text(first).strip("'\"`").lower() in ("md5", "sha1"):
            self.add("CG106", node, f"{text(first)} is not collision resistant.", name)
        if name in ("document.write", "document.writeln") or method == "insertAdjacentHTML":
            if is_dynamic(values[-1]):
                self.add(
                    "CG113", node, f"{name}() writes a value into the page without escaping.", name
                )

    def check_new_expression(self, node: Node) -> None:
        if text(node.child_by_field_name("constructor")) == "Function":
            self.add("CG101", node, "new Function() runs whatever text reaches it.", "Function")

    def check_assignment_expression(self, node: Node) -> None:
        target, value = node.child_by_field_name("left"), node.child_by_field_name("right")
        name = text(target).rpartition(".")[2]
        if name in ("innerHTML", "outerHTML") and is_dynamic(value):
            self.add("CG113", node, f"{name} is set to a value without escaping.", name)
        self.check_value(name, value)

    def check_variable_declarator(self, node: Node) -> None:
        self.check_value(text(node.child_by_field_name("name")), node.child_by_field_name("value"))

    def check_pair(self, node: Node) -> None:
        name, value = (
            text(node.child_by_field_name("key")).strip("'\""),
            node.child_by_field_name("value"),
        )
        if name == "rejectUnauthorized" and text(value) == "false":
            self.add("CG107", node, "rejectUnauthorized: false accepts every certificate.", name)
        if (
            name == "__html"
            and value
            and is_dynamic(value)
            and "sanitize" not in text(value).lower()
        ):
            self.add(
                "CG113", node, "dangerouslySetInnerHTML gets a value that is not cleaned.", name
            )
        self.check_value(name, value)

    def check_value(self, name: str, value: Node | None) -> None:
        if value is None:
            return
        if value.type == "string" and is_secret(name, text(value).strip("'\"")):
            self.add("CG104", value, f"'{name}' is set to a hardcoded value.", name)
        if TOKENISH.search(name) and "Math.random()" in text(value) and value.type not in FUNCTIONS:
            self.add("CG110", value, "Math.random() creates a secret value.", name)

    def check_catch_clause(self, node: Node) -> None:
        body = node.child_by_field_name("body")
        if body and body.named_child_count == 0:  # a comment that explains it counts as a child
            self.add("CG203", node, "The error is caught and nothing happens.")

    def check_binary_expression(self, node: Node) -> None:
        operator = text(node.child_by_field_name("operator"))
        right = node.child_by_field_name("right")
        if operator in ("==", "!=") and text(right) not in (
            "null",
            "undefined",
        ):  # x == null is a common short form
            self.add("CG212", node, f"{operator} converts the types before it compares.", operator)
