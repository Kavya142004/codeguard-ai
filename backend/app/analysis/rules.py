"""Rule catalogue and AST checks.

Each rule has a stable id, so findings can be triaged, suppressed and compared
between scans. Add ``# codeguard: ignore`` or ``# codeguard: ignore[CG101]`` to a
line to suppress findings on it.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from app.analysis.dataflow import DataFlow, Step
from app.analysis.metrics import FunctionMetrics, iter_functions

CRITICAL, HIGH, MEDIUM, LOW = "critical", "high", "medium", "low"
SECURITY, RELIABILITY, MAINTAINABILITY = "security", "reliability", "maintainability"


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    name: str
    category: str
    severity: str
    description: str
    suggestion: str
    cwe: str | None = None


@dataclass(slots=True)
class RawFinding:
    rule: Rule
    line: int
    col: int
    end_line: int
    message: str
    symbol: str = ""
    severity: str = ""
    way: tuple[Step, ...] = ()  # how input of the user gets here, see dataflow.py

    def __post_init__(self) -> None:
        self.severity = self.severity or self.rule.severity


_ALL = [
    Rule("CG101", "Dynamic code execution", SECURITY, CRITICAL,
         "eval() or exec() runs whatever string reaches it.",
         "Use ast.literal_eval() for data, or map allowed names to functions.", "CWE-95"),
    Rule("CG102", "Shell command injection", SECURITY, CRITICAL,
         "A command is run through the shell and is built from a non-constant string.",
         "Pass a list of arguments and drop shell=True.", "CWE-78"),
    Rule("CG103", "SQL built from strings", SECURITY, CRITICAL,
         "A query is assembled with formatting or concatenation, which allows SQL injection.",
         "Use placeholders and pass values as query parameters.", "CWE-89"),
    Rule("CG104", "Hardcoded secret", SECURITY, HIGH,
         "A credential appears to be written directly in the source.",
         "Read it from an environment variable or secret manager, then rotate the exposed value.",
         "CWE-798"),
    Rule("CG105", "Unsafe deserialization", SECURITY, HIGH,
         "pickle, marshal, shelve and yaml.load can execute code while loading data.",
         "Use json, or yaml.safe_load() for YAML.", "CWE-502"),
    Rule("CG106", "Weak hash algorithm", SECURITY, MEDIUM,
         "MD5 and SHA-1 are broken for security purposes.",
         "Use hashlib.sha256(), or argon2/bcrypt for passwords. "
         "For checksums pass usedforsecurity=False.", "CWE-327"),
    Rule("CG107", "TLS verification disabled", SECURITY, HIGH,
         "verify=False accepts any certificate, so traffic can be intercepted.",
         "Remove verify=False, or pass the path of a CA bundle.", "CWE-295"),
    Rule("CG108", "Insecure temporary file", SECURITY, MEDIUM,
         "tempfile.mktemp() leaves a gap in which another process can create the file.",
         "Use tempfile.NamedTemporaryFile() or tempfile.mkstemp().", "CWE-377"),
    Rule("CG109", "Debug mode enabled", SECURITY, MEDIUM,
         "Debug servers expose an interactive console and stack traces.",
         "Read the debug flag from configuration and default it to False.", "CWE-489"),
    Rule("CG110", "Predictable random token", SECURITY, MEDIUM,
         "The random module is predictable and must not generate secrets.",
         "Use the secrets module.", "CWE-338"),
    Rule("CG111", "Path from user input", SECURITY, HIGH,
         "With a name like ../../etc/passwd a user can reach files outside of the folder.",
         "Use werkzeug's secure_filename(), or check that the resolved path is inside the folder.",
         "CWE-22"),
    Rule("CG112", "Request to a user-supplied address", SECURITY, HIGH,
         "A user can make the server call internal services that are not public (SSRF).",
         "Allow only known hosts.", "CWE-918"),
    Rule("CG113", "User input in HTML", SECURITY, HIGH,
         "Input is sent back as HTML without escaping, so it can contain a script (XSS).",
         "Use a template with automatic escaping, or html.escape().", "CWE-79"),
    Rule("CG114", "Redirect to a user-supplied address", SECURITY, MEDIUM,
         "A link to your site can send people to a fake site.",
         "Redirect only to paths of your own site.", "CWE-601"),
    Rule("CG115", "Cookie without Secure", SECURITY, MEDIUM,
         "Without secure=True the cookie is also sent over unencrypted connections.",
         "Pass secure=True and httponly=True.", "CWE-614"),
    Rule("CG116", "XML with external entities", SECURITY, HIGH,
         "XML can then read local files of the server (XXE).",
         "Leave external entities switched off, or use the defusedxml package.", "CWE-611"),
    Rule("CG117", "XPath built from user input", SECURITY, HIGH,
         "A user can change the query and read other parts of the document.",
         "Pass values as XPath variables: root.xpath('//user[@id=$id]', id=user_id).", "CWE-643"),
    Rule("CG118", "LDAP filter built from user input", SECURITY, HIGH,
         "A user can change the filter, for example to sign in without a password.",
         "Use escape_filter_chars() from the LDAP library.", "CWE-90"),
    Rule("CG201", "Mutable default argument", RELIABILITY, HIGH,
         "The default list, dict or set is created once and shared by every call.",
         "Default to None and create the object inside the function."),
    Rule("CG202", "Bare except", RELIABILITY, MEDIUM,
         "A bare except also catches KeyboardInterrupt and SystemExit.",
         "Catch the specific exceptions you expect.", "CWE-396"),
    Rule("CG203", "Silently swallowed exception", RELIABILITY, MEDIUM,
         "The error is discarded, so failures become invisible.",
         "Log the exception, handle it, or let it propagate.", "CWE-390"),
    Rule("CG204", "Identity comparison with literal", RELIABILITY, HIGH,
         "'is' compares object identity; the result for literals depends on interning.",
         "Use == or != to compare values."),
    Rule("CG205", "Unreachable code", RELIABILITY, MEDIUM,
         "Statements after return, raise, break or continue never run.",
         "Delete the dead code or fix the control flow.", "CWE-561"),
    Rule("CG206", "Return in finally", RELIABILITY, HIGH,
         "A return in finally discards any exception that was being raised.",
         "Move the return after the try statement.", "CWE-584"),
    Rule("CG207", "Duplicate dictionary key", RELIABILITY, HIGH,
         "The later value silently replaces the earlier one.",
         "Remove or rename one of the keys."),
    Rule("CG208", "HTTP call without timeout", RELIABILITY, MEDIUM,
         "Without a timeout the call can hang forever.",
         "Pass timeout=..., for example timeout=10.", "CWE-400"),
    Rule("CG209", "Closure captures loop variable", RELIABILITY, MEDIUM,
         "The lambda sees the variable's last value, not its value in this iteration.",
         "Bind it as a default: lambda x=x: ..."),
    Rule("CG210", "Assertion always true", RELIABILITY, HIGH,
         "assert (condition, message) tests a non-empty tuple, which is always true.",
         "Remove the parentheses: assert condition, message."),
    Rule("CG211", "File opened without context manager", RELIABILITY, LOW,
         "The file may stay open if an exception is raised.",
         "Use: with open(...) as f:", "CWE-772"),
    Rule("CG212", "Loose comparison", RELIABILITY, LOW,
         "In JavaScript 0 == '' and '1' == 1 are true, because == converts the types.",
         "Use === or !==."),
    Rule("CG401", "Dependency with a known vulnerability", SECURITY, HIGH,
         "This version of the package has a published security problem.",
         "Update to a version where it is fixed.", "CWE-1395"),
    Rule("CG301", "High cyclomatic complexity", MAINTAINABILITY, MEDIUM,
         "The function has many independent paths, each of which needs a test.",
         "Extract branches into well-named helper functions."),
    Rule("CG302", "Long function", MAINTAINABILITY, LOW,
         "Long functions are hard to read and test.",
         "Split it into steps that each do one thing."),
    Rule("CG303", "Too many parameters", MAINTAINABILITY, LOW,
         "Long parameter lists are easy to call incorrectly.",
         "Group related parameters into a dataclass."),
    Rule("CG304", "Deep nesting", MAINTAINABILITY, MEDIUM,
         "Deeply nested blocks hide the main path of the function.",
         "Use early returns or extract inner blocks."),
    Rule("CG305", "Wildcard import", MAINTAINABILITY, LOW,
         "import * hides where names come from and can shadow others.",
         "Import the names you use."),
    Rule("CG306", "Comparison to None with ==", MAINTAINABILITY, LOW,
         "== can be overridden and give a wrong answer for None.",
         "Use 'is None' or 'is not None'."),
]  # fmt: skip
RULES: dict[str, Rule] = {rule.id: rule for rule in _ALL}

LOWER = {CRITICAL: HIGH, HIGH: MEDIUM}
COMPLEXITY_LIMIT, LENGTH_LIMIT, PARAMS_LIMIT, NESTING_LIMIT = 10, 60, 6, 4

_SECRET_NAME = re.compile(
    r"(passwo?r?d|passwd|secret|api_?key|access_?key|auth_?token|private_?key|token)$", re.I
)
_PLACEHOLDER = re.compile(
    r"^(\s*|x+|\*+|<.*>|\$\{.*\}|\{.*\}|changeme|change[-_ ]me|your[-_ ].*|example.*|none|null|"
    r"password|secret|token|test|dummy|placeholder)$",
    re.I,
)
_KNOWN_SECRET = re.compile(
    r"^(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|sk_live_[A-Za-z0-9]{16,}|xox[abp]-[\w-]{10,})$"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)
_SQL = re.compile(
    r"^\s*(select\b.+\bfrom|insert\s+into|update\b.+\bset|delete\s+from|drop\s+table)\b",
    re.I | re.S,
)
TOKENISH = re.compile(r"(token|secret|passw|otp|session_?id|nonce|salt)", re.I)
_SESSION_WORDS = re.compile(r"(cookie|session|token|passw|secret|csrf)", re.I)
_IGNORE = re.compile(r"(?:#|//)\s*codeguard:\s*ignore(?:\[([A-Z0-9,\s]+)\])?")
_HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
_TERMINATORS = (ast.Return, ast.Raise, ast.Break, ast.Continue)
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def dotted_name(node: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    parts.append(node.id)
    return ".".join(reversed(parts))


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _is_const(node: ast.AST | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def _string_prefix(node: ast.AST) -> str | None:
    """Text of a dynamically built string, or None when the node is not one."""
    if isinstance(node, ast.JoinedStr):
        if not any(isinstance(v, ast.FormattedValue) for v in node.values):
            return None
        return "".join(v.value if isinstance(v, ast.Constant) else "{}" for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        left = node.left
        if isinstance(node.op, ast.Add) and isinstance(node.right, ast.Constant):
            return _string_prefix(left)
        if isinstance(left, ast.Constant) and isinstance(left.value, str):
            return left.value
        return _string_prefix(left)
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and isinstance(node.func.value, ast.Constant)
        and isinstance(node.func.value.value, str)
    ):
        return node.func.value.value
    return None


def _walk_same_scope(nodes: Iterable[ast.AST]) -> Iterator[ast.AST]:
    stack = list(nodes)
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, _SCOPES):
            stack.extend(ast.iter_child_nodes(node))


def _is_suppressed(finding: RawFinding, lines: list[str]) -> bool:
    if not 0 < finding.line <= len(lines):
        return False
    match = _IGNORE.search(lines[finding.line - 1])
    if not match:
        return False
    return match[1] is None or finding.rule.id in {s.strip() for s in match[1].split(",")}


def is_secret(name: str, text: str) -> bool:
    """Does the name say that it is a secret, and does the text look like a real one?"""
    looks_secret = (
        _SECRET_NAME.search(name) and len(text) >= 6 and " " not in text
        and not _PLACEHOLDER.match(text) and text.lower() != name.lower()
    )  # fmt: skip
    return bool(looks_secret or _KNOWN_SECRET.search(text))


class RuleEngine:
    def __init__(self, tree: ast.Module, source: str, functions: list[FunctionMetrics]) -> None:
        self.tree = tree
        self.lines = source.splitlines()
        self.functions = functions
        self.findings: list[RawFinding] = []
        self.imports = self._resolve_imports()
        self.managed_opens: set[int] = set()
        self.sql_variables: set[int] = set()

    def run(self) -> list[RawFinding]:
        nodes = list(ast.walk(self.tree))
        for node in nodes:
            if isinstance(node, (ast.With, ast.AsyncWith)):
                self.managed_opens |= {id(item.context_expr) for item in node.items}
        for scope in [self.tree, *(fn for _, fn, _ in iter_functions(self.tree))]:
            self._find_sql_variables(scope)
        for node in nodes:
            check = getattr(self, f"_check_{type(node).__name__}", None)
            if check:
                check(node)
            for field in ("body", "orelse", "finalbody"):
                block = getattr(node, field, None)
                if isinstance(block, list):
                    self._check_block(block)
        for _, fn, _ in iter_functions(self.tree):
            self._check_defaults(fn)
        self._check_random()
        self.findings += self.size_findings(self.functions)
        self._follow_input()
        return self.without_ignored(self.findings, self.lines)

    @staticmethod
    def without_ignored(findings: list[RawFinding], lines: list[str]) -> list[RawFinding]:
        kept = {(f.rule.id, f.line, f.col): f for f in findings if not _is_suppressed(f, lines)}
        return sorted(kept.values(), key=lambda f: (f.line, f.col, f.rule.id))

    def _follow_input(self) -> None:
        """Findings of the data flow analysis. We know that input of the user gets there, so
        they replace the simple finding on the same call. Simple findings where we do not
        know who controls the value count one level lower."""
        problems = DataFlow(self.tree, self._call_name).run()
        proven = {(p.rule_id, p.node.lineno) for p in problems}
        self.findings = [f for f in self.findings if (f.rule.id, f.line) not in proven]
        for finding in self.findings:
            if finding.rule.id in ("CG101", "CG102", "CG103", "CG105"):
                finding.severity = LOWER[finding.rule.severity]
        for problem in problems:
            if isinstance(problem.node, ast.Return):
                name, message = "return", "Input of the user is returned as HTML."
            else:
                name = self._call_name(problem.node.func) or ast.unparse(problem.node.func)
                message = f"Input of the user reaches {name}()."
            self._add(problem.rule_id, problem.node, message, name)
            self.findings[-1].way = problem.way

    # -- helpers ---------------------------------------------------------------
    def _add(self, rule_id: str, node: ast.AST, message: str, symbol: str = "") -> None:
        line = getattr(node, "lineno", 1)
        self.findings.append(
            RawFinding(RULES[rule_id], line, getattr(node, "col_offset", 0) + 1,
                       getattr(node, "end_lineno", None) or line, message, symbol)
        )  # fmt: skip

    def _find_sql_variables(self, scope: ast.AST) -> None:
        """Remember variables like ``query = f"SELECT ... {x}"`` in the same function."""
        nodes = list(_walk_same_scope(scope.body))
        names = set()
        for node in nodes:
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                text = _string_prefix(node.value)
                if text is not None and _SQL.match(text):
                    names.add(node.targets[0].id)
        for node in nodes:
            if isinstance(node, ast.Name) and node.id in names:
                self.sql_variables.add(id(node))

    def _resolve_imports(self) -> dict[str, str]:
        """Map local names to real ones, so ``import subprocess as sp`` is understood."""
        names: dict[str, str] = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        names[alias.asname] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                for alias in node.names:
                    names[alias.asname or alias.name] = f"{node.module}.{alias.name}"
        return names

    def _call_name(self, func: ast.AST) -> str:
        name = dotted_name(func)
        head, _, rest = name.partition(".")
        resolved = self.imports.get(head, head)
        return f"{resolved}.{rest}" if rest else resolved

    # -- node checks -----------------------------------------------------------
    def _check_Call(self, node: ast.Call) -> None:
        name = self._call_name(node.func)
        if name in ("eval", "exec") and node.args and not isinstance(node.args[0], ast.Constant):
            self._add("CG101", node, f"{name}() is called with a non-constant argument.", name)

        shell = name in ("os.system", "os.popen") or (
            name.startswith("subprocess.") and _is_const(_keyword(node, "shell"), True)
        )
        if shell and node.args and not isinstance(node.args[0], ast.Constant):
            self._add("CG102", node, f"{name}() runs a dynamic string in the shell.", name)

        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        if method in ("execute", "executemany", "executescript", "raw") and node.args:
            text = _string_prefix(node.args[0])
            from_variable = id(node.args[0]) in self.sql_variables
            if from_variable or (text is not None and _SQL.match(text)):
                self._add(
                    "CG103", node, "The SQL statement is built from a dynamic string.", method
                )

        if name in ("pickle.load", "pickle.loads", "marshal.load", "marshal.loads", "shelve.open",
                    "dill.load", "dill.loads"):  # fmt: skip
            self._add("CG105", node, f"{name}() can execute code from untrusted data.", name)
        elif name in ("yaml.load", "yaml.load_all"):
            loader = _keyword(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or "Safe" not in dotted_name(loader):
                self._add("CG105", node, f"{name}() is used without a safe loader.", name)

        if name == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant):
            name = f"hashlib.{str(node.args[0].value).lower()}"
        if name in ("hashlib.md5", "hashlib.sha1") and not _is_const(
            _keyword(node, "usedforsecurity"), False
        ):
            self._add("CG106", node, f"{name}() is not collision resistant.", name)
        if _is_const(_keyword(node, "verify"), False):
            self._add("CG107", node, f"{name or 'This call'} disables certificate checks.", name)
        is_cookie = method == "set_cookie" and len(node.args) + len(node.keywords) > 1
        if is_cookie and not any(k.arg is None for k in node.keywords):
            secure = _keyword(node, "secure")
            if secure is None or _is_const(secure, False):
                self._add("CG115", node, "The cookie is set without secure=True.", method)
        entities = method == "setFeature" and len(node.args) == 2 and _is_const(node.args[1], True)
        if entities and "external" in ast.unparse(node.args[0]):
            self._add("CG116", node, "External entities are switched on.", method)
        if name == "lxml.etree.XMLParser" and _is_const(_keyword(node, "resolve_entities"), True):
            self._add("CG116", node, "resolve_entities=True is set.", name)
        if name == "tempfile.mktemp":
            self._add("CG108", node, "tempfile.mktemp() is open to a race condition.", name)
        if method == "run" and _is_const(_keyword(node, "debug"), True):
            self._add("CG109", node, "The server is started with debug=True.", name)

        verb = name.rpartition(".")
        if verb[0] == "requests" and verb[2] in _HTTP_VERBS:
            has_kwargs = any(k.arg is None for k in node.keywords)
            if _keyword(node, "timeout") is None and not has_kwargs:
                self._add("CG208", node, f"{name}() has no timeout.", name)
        if name == "open" and id(node) not in self.managed_opens:
            self._add("CG211", node, "open() is not used in a with statement.", name)

    def _check_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._check_binding(target, node.value, node)

    def _check_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._check_binding(node.target, node.value, node)

    def _check_keyword(self, node: ast.keyword) -> None:
        if node.arg:
            self._check_secret(node.arg, node.value, node.value)

    def _check_binding(self, target: ast.AST, value: ast.expr, node: ast.AST) -> None:
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
            name = str(target.slice.value)
        else:
            name = dotted_name(target).rpartition(".")[2]
        if not name:
            return
        self._check_secret(name, value, node)
        if name.upper() == "DEBUG" and name.isupper() and _is_const(value, True):
            self._add("CG109", node, "DEBUG is hardcoded to True.", name)

    def _check_random(self) -> None:
        """random is fine for games and tests, but not for a token. We look at the name of the
        variable and at the function: does it work with cookies, sessions or passwords?"""
        for scope in [self.tree, *(fn for _, fn, _ in iter_functions(self.tree))]:
            nodes = list(_walk_same_scope(scope.body))
            names = {n.id for n in nodes if isinstance(n, ast.Name)}
            names |= {n.attr for n in nodes if isinstance(n, ast.Attribute)}
            names |= {getattr(scope, "name", "")}
            sensitive = scope is not self.tree and any(_SESSION_WORDS.search(n) for n in names)
            for node in nodes:
                value = getattr(node, "value", None)
                targets = getattr(node, "targets", [getattr(node, "target", None)])
                if not isinstance(node, (ast.Assign, ast.AnnAssign, ast.Return)) or value is None:
                    continue
                target = " ".join(ast.unparse(t) for t in targets if t is not None)
                if not (sensitive or TOKENISH.search(target)):
                    continue
                for call in ast.walk(value):
                    if isinstance(call, ast.Call):
                        name = self._call_name(call.func)
                        if name.startswith("random.") and "SystemRandom" not in name:
                            self._add("CG110", call, f"{name}() creates a secret value.", name)

    def _check_secret(self, name: str, value: ast.expr, node: ast.AST) -> None:
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
            return
        if is_secret(name, value.value):
            self._add("CG104", node, f"'{name}' is set to a hardcoded value.", name)

    def _check_Dict(self, node: ast.Dict) -> None:
        seen: set[tuple[type, object]] = set()
        for key, value in zip(node.keys, node.values, strict=True):
            if not isinstance(key, ast.Constant):
                continue
            marker = (type(key.value), key.value)
            if marker in seen:
                self._add(
                    "CG207", key, f"Key {key.value!r} appears more than once.", str(key.value)
                )
            seen.add(marker)
            if isinstance(key.value, str):
                self._check_secret(key.value, value, value)

    def _check_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is None and not any(
            isinstance(n, ast.Raise) for n in _walk_same_scope(node.body)
        ):
            self._add("CG202", node, "Bare except catches every exception.")
        broad = node.type is None or dotted_name(node.type) in ("Exception", "BaseException")
        only = node.body[0]
        is_noop = isinstance(only, ast.Pass) or (
            isinstance(only, ast.Expr) and _is_const(only.value, ...)
        )
        if broad and len(node.body) == 1 and is_noop:
            self._add("CG203", node, "The exception is caught and ignored.")

    def _check_Compare(self, node: ast.Compare) -> None:
        operands = [node.left, *node.comparators]
        for left, op, right in zip(operands, node.ops, operands[1:], strict=False):
            pair = (left, right)
            if isinstance(op, (ast.Is, ast.IsNot)) and any(
                isinstance(n, ast.Constant)
                and isinstance(n.value, (str, bytes, int, float))
                and not isinstance(n.value, bool)
                for n in pair
            ):
                self._add("CG204", node, "A literal is compared with 'is'.")
            if isinstance(op, (ast.Eq, ast.NotEq)) and any(_is_const(n, None) for n in pair):
                self._add("CG306", node, "None is compared with == or !=.")

    def _check_Try(self, node: ast.Try) -> None:
        for child in _walk_same_scope(node.finalbody):
            if isinstance(child, ast.Return):
                self._add("CG206", child, "This return hides exceptions from the try block.")

    def _check_Assert(self, node: ast.Assert) -> None:
        if isinstance(node.test, ast.Tuple) and node.test.elts:
            self._add("CG210", node, "The assertion tests a tuple and can never fail.")

    def _check_ImportFrom(self, node: ast.ImportFrom) -> None:
        if any(alias.name == "*" for alias in node.names):
            self._add("CG305", node, f"Everything is imported from {node.module or '.'}.",
                      node.module or "")  # fmt: skip

    def _check_For(self, node: ast.For) -> None:
        targets = {n.id for n in ast.walk(node.target) if isinstance(n, ast.Name)}
        for child in _walk_same_scope(node.body):
            # Only lambdas that outlive the iteration (stored or appended) are a problem.
            if isinstance(child, ast.Assign) and isinstance(child.value, ast.Lambda):
                stored = [child.value]
            elif (
                isinstance(child, ast.Call)
                and isinstance(child.func, ast.Attribute)
                and child.func.attr in ("append", "add", "add_callback", "connect")
            ):
                stored = [a for a in child.args if isinstance(a, ast.Lambda)]
            else:
                continue
            for fn in stored:
                bound = {a.arg for a in ast.walk(fn.args) if isinstance(a, ast.arg)}
                used = {n.id for n in ast.walk(fn.body) if isinstance(n, ast.Name)}
                captured = sorted((used & targets) - bound)
                if captured:
                    self._add("CG209", fn, f"The lambda captures loop variable '{captured[0]}'.",
                              captured[0])  # fmt: skip

    def _check_block(self, block: list) -> None:
        for current, following in zip(block, block[1:], strict=False):
            if isinstance(current, _TERMINATORS):
                self._add("CG205", following,
                          f"This code follows {type(current).__name__.lower()}.")  # fmt: skip
                return

    def _check_defaults(self, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for default in [*fn.args.defaults, *fn.args.kw_defaults]:
            is_factory = isinstance(default, ast.Call) and dotted_name(default.func) in (
                "list", "dict", "set",
            )  # fmt: skip
            if is_factory or isinstance(default, (ast.List, ast.Dict, ast.Set)):
                self._add("CG201", default, f"'{fn.name}' has a mutable default value.", fn.name)

    @staticmethod
    def size_findings(functions: list[FunctionMetrics]) -> list[RawFinding]:
        findings = []
        limits = (
            ("CG301", "cyclomatic", COMPLEXITY_LIMIT, "has cyclomatic complexity"),
            ("CG302", "sloc", LENGTH_LIMIT, "has too many code lines:"),
            ("CG303", "n_params", PARAMS_LIMIT, "has too many parameters:"),
            ("CG304", "max_nesting", NESTING_LIMIT, "has nesting depth"),
        )
        for fn in functions:
            for rule_id, feature, limit, text in limits:
                value = int(fn.features[feature])
                if value > limit:
                    findings.append(
                        RawFinding(RULES[rule_id], fn.start_line, 1, fn.start_line,
                                   f"'{fn.qualname}' {text} {value} (limit {limit}).", fn.qualname)
                    )  # fmt: skip
        return findings
