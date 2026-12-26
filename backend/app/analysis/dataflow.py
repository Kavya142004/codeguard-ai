"""Data flow: follows input of the user through a file until it reaches a dangerous call.

    name = request.args["name"]          <- input
    query = "SELECT ... " + name         <- passes it on
    db.execute(query)                    <- dangerous call: finding with the whole way

Each variable has a "taint": the origins of its value and the way from there. For every function we also remember which of
its parameters reach a dangerous call or the return value. So the way is found across functions of the same file.

Limits: only one file at a time, no attributes of objects between functions, and unknown functions are trusted to
return something clean. That misses some problems, but it keeps the number of false alarms low.
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass, field

from app.analysis.constants import UNKNOWN, matching_cases, value_of

Step = tuple[int, str]  # line number and what happens there
Taint = dict[str, tuple[Step, ...]]  # origin -> the way. Origin: "input" or the name of a parameter

INPUT = "input"
MAX_STEPS = 8

WEB_LIBRARIES = {
    "flask",
    "quart",
    "django",
    "fastapi",
    "starlette",
    "sanic",
    "bottle",
    "tornado",
    "aiohttp",
}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
REQUEST_NAMES = {"request", "req", "flask.request"}
REQUEST_PARTS = {"args", "form", "values", "json", "data", "files", "cookies", "headers", "query_string",
                 "GET", "POST", "query_params", "path_params", "get_json", "get_data", "body"}  # fmt: skip
INPUT_VALUES = {"sys.argv"}
INPUT_CALLS = {"input", "sys.stdin.read", "sys.stdin.readline"}
ROUTES = {"route", "get", "post", "put", "patch", "delete", "websocket"}
SAFE_TYPES = {
    "int",
    "float",
    "bool",
    "UUID",
    "uuid.UUID",
    "date",
    "datetime",
    "Decimal",
    "Request",
    "Session",
}

# These return something harmless even for dangerous input
CLEANERS = {"int", "float", "bool", "len", "hash", "ord", "uuid.UUID", "shlex.quote", "ast.literal_eval",
            "werkzeug.utils.secure_filename", "os.path.basename", "isinstance", "decimal.Decimal"}  # fmt: skip
HTML_CLEANERS = {"html.escape", "markupsafe.escape", "flask.escape", "bleach.clean"}
# These give their input back in another form
PASS_ON = {"str", "repr", "format", "bytes", "bytearray", "list", "tuple", "set", "dict", "sorted", "reversed", "next",
           "iter", "enumerate", "zip", "os.path.join", "os.path.normpath", "os.path.abspath", "os.path.expanduser",
           "pathlib.Path", "json.loads", "json.dumps", "urllib.parse.unquote", "urllib.parse.unquote_plus",
           "urllib.parse.urljoin", "copy.copy", "copy.deepcopy", "map",
           "filter", "flask.make_response", "textwrap.dedent", "io.StringIO", "io.BytesIO"}  # fmt: skip
FILE_CALLS = {"open", "codecs.open", "io.open", "os.open", "os.remove", "os.unlink", "os.listdir", "os.path.exists",
              "shutil.rmtree", "shutil.copy", "flask.send_file"}  # fmt: skip
LOCAL_RULES = {
    "CG101",
    "CG102",
    "CG103",
    "CG105",
}  # also a problem when the input comes from the command line
CHECKS = {
    "startswith",
    "endswith",
    "isalnum",
    "isdigit",
    "isidentifier",
    "isnumeric",
    "is_relative_to",
}
CLEAN_METHODS = {
    "hexdigest",
    "digest",
    "isdigit",
    "isalnum",
    "startswith",
    "endswith",
    "count",
    "index",
    "find",
}


def is_local(text: str) -> bool:
    return any(name in text for name in ("sys.argv", "sys.stdin", "input()"))


@dataclass(frozen=True)
class Problem:
    rule_id: str
    node: ast.Call | ast.Return
    way: tuple[Step, ...]


@dataclass
class Summary:
    """What a function does with its parameters. It is filled while the function is read."""

    parameters: list[str]
    dangers: dict[str, list[Problem]] = field(default_factory=dict)  # parameter -> what it reaches
    returns: Taint = field(default_factory=dict)


def merge(*taints: Taint) -> Taint:
    """The value can come from several places. The shortest way to each origin is kept."""
    result: Taint = {}
    for taint in taints:
        for origin, way in taint.items():
            if origin not in result or len(way) < len(result[origin]):
                result[origin] = way
    return result


def add_step(taint: Taint, line: int, text: str) -> Taint:
    return {
        origin: way if way and way[-1][0] == line or len(way) >= MAX_STEPS else (*way, (line, text))
        for origin, way in taint.items()
    }


class DataFlow:
    def __init__(self, tree: ast.Module, call_name: Callable[[ast.AST], str]) -> None:
        self.tree, self.call_name = tree, call_name
        modules = [n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)]
        modules += [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
        self.uses_flask = "flask" in modules
        self.is_web = any(m and m.partition(".")[0] in WEB_LIBRARIES for m in modules)
        self.libraries = " ".join(module for module in modules if module)
        self.problems: dict[tuple[str, int, int], Problem] = {}
        self.functions = [
            n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        self.summaries = {
            fn.name: Summary(
                [a.arg for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)]
            )
            for fn in self.functions
        }

    def run(self) -> list[Problem]:
        # One function can call another one that comes later in the file, so read everything three times
        for _ in range(3):
            self.current = Summary([])
            self.variables: dict[str, Taint] = {}
            self.known: dict[str, object] = {}  # variables with a fixed value, see constants.py
            self.returns_html = False
            self.read_block(self.tree.body)
            top_level, known = dict(self.variables), dict(self.known)
            for fn in self.functions:
                self.current = self.summaries[fn.name]
                parameters = self.parameters_of(fn)
                self.variables = top_level | parameters
                self.known = {
                    name: value for name, value in known.items() if name not in parameters
                }
                self.returns_html = self.uses_flask and self.is_route(fn)
                self.read_block(fn.body)
        return list(self.problems.values())

    # ---- where input comes from

    def is_route(self, fn: ast.FunctionDef) -> bool:
        calls = [d.func for d in fn.decorator_list if isinstance(d, ast.Call)]
        return any(isinstance(call, ast.Attribute) and call.attr in ROUTES for call in calls)

    def parameters_of(self, fn: ast.FunctionDef) -> dict[str, Taint]:
        taints: dict[str, Taint] = {}
        arguments = (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)
        is_route = self.is_route(fn)
        for argument in arguments:
            if argument.arg in ("self", "cls"):
                continue
            taints[argument.arg] = {argument.arg: ()}
            kind = ast.unparse(argument.annotation) if argument.annotation else ""
            if is_route and kind.split(" |")[0] not in SAFE_TYPES and "Depends" not in kind:
                text = f"{argument.arg} comes from the address or the body of the request"
                taints[argument.arg][INPUT] = ((fn.lineno, text),)
        for argument, default in zip(
            reversed(fn.args.args), reversed(fn.args.defaults), strict=False
        ):
            if "Depends" in ast.unparse(default):
                taints[argument.arg] = {}
        return taints

    def input_of(self, node: ast.AST) -> Taint | None:
        name = self.call_name(node)
        parent, _, part = name.rpartition(".")
        is_request = self.is_web and parent in REQUEST_NAMES and part in REQUEST_PARTS
        if is_request or name in INPUT_VALUES:
            return {INPUT: ((node.lineno, f"input from {name}"),)}
        return None

    # ---- statements

    def read_block(self, block: list[ast.stmt]) -> None:
        for statement in block:
            self.read(statement)

    def read(self, node: ast.stmt) -> None:
        match node:
            case ast.FunctionDef() | ast.AsyncFunctionDef():
                return  # is read on its own
            case ast.ClassDef():
                self.read_block(node.body)
            case ast.Assign():
                taint = self.taint_of(node.value)
                for target in node.targets:
                    self.assign(target, taint, node.lineno, value_of(node.value, self.known))
            case ast.AnnAssign() if node.value:
                self.assign(node.target, self.taint_of(node.value), node.lineno)
            case ast.AugAssign():
                self.assign(
                    node.target,
                    merge(self.taint_of(node.target), self.taint_of(node.value)),
                    node.lineno,
                )
            case ast.If():
                self.taint_of(node.test)
                answer = value_of(node.test, self.known)
                if answer is UNKNOWN:
                    self.read_branches([node.body, node.orelse])
                else:
                    self.read_block(node.body if answer else node.orelse)
                if isinstance(node.body[-1], (ast.Return, ast.Raise, ast.Continue)):
                    self.trust_checked(node.test)
            case ast.Match():
                self.taint_of(node.subject)
                cases = matching_cases(node, value_of(node.subject, self.known))
                self.read_branches([case.body for case in cases] or [[]])
            case ast.For() | ast.AsyncFor():
                self.assign(node.target, self.taint_of(node.iter), node.lineno)
                self.read_branches(
                    [node.body + node.body, []]
                )  # two rounds: a value can come from the round before
                self.read_block(node.orelse)
            case ast.While():
                self.taint_of(node.test)
                self.read_branches([node.body + node.body, []])
            case ast.Try() | ast.TryStar():
                self.read_branches(
                    [node.body + node.orelse, *(node.body + h.body for h in node.handlers)]
                )
                self.read_block(node.finalbody)
            case ast.With() | ast.AsyncWith():
                for item in node.items:
                    taint = self.taint_of(item.context_expr)
                    if item.optional_vars:
                        self.assign(item.optional_vars, taint, node.lineno)
                self.read_block(node.body)
            case ast.Return() if node.value:
                taint = self.taint_of(node.value)
                self.current.returns = merge(self.current.returns, taint)
                is_data = isinstance(node.value, (ast.Dict, ast.List))  # Flask sends it as JSON
                if self.returns_html and INPUT in taint and not is_data:
                    self.report("CG113", node, {INPUT: taint[INPUT]})
            case _:
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.expr):
                        self.taint_of(child)

    def read_branches(self, blocks: list[list[ast.stmt]]) -> None:
        """Only one of the blocks runs, so every variable can have the value of each of them afterwards."""
        before, known, results, values = self.variables, self.known, [], []
        for block in blocks:
            self.variables, self.known = dict(before), dict(known)
            self.read_block(block)
            results.append(self.variables)
            values.append(self.known)
        same = set(values[0].items()).intersection(*(v.items() for v in values))
        self.known = dict(same)
        names = {name for result in results for name in result}
        self.variables = {
            name: merge(*(result.get(name, {}) for result in results)) for name in names
        }

    def trust_checked(self, test: ast.expr) -> None:
        """``if not name.isalnum(): return``: after it, the name was checked and is fine."""
        for node in ast.walk(test):
            checked = None
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                is_match = node.func.attr in ("match", "fullmatch") and node.args
                checked = (
                    node.args[-1]
                    if is_match
                    else node.func.value
                    if node.func.attr in CHECKS
                    else None
                )
            elif isinstance(node, ast.Compare) and isinstance(node.ops[0], (ast.In, ast.NotIn)):
                checked = node.left if isinstance(node.ops[0], ast.NotIn) else node.comparators[0]
            for name in ast.walk(checked) if checked else ():
                if isinstance(name, ast.Name):
                    self.variables[name.id] = {}

    def assign(self, target: ast.expr, taint: Taint, line: int, value: object = UNKNOWN) -> None:
        match target:
            case ast.Name():
                self.known.pop(target.id, None)
                if value is not UNKNOWN:
                    self.known[target.id] = value
                self.variables[target.id] = add_step(taint, line, f"goes into {target.id}")
            case ast.Tuple() | ast.List():
                for part in target.elts:
                    self.assign(part, taint, line)
            case ast.Starred():
                self.assign(target.value, taint, line)
            case (
                ast.Subscript() | ast.Attribute()
            ):  # data["name"] = value: now the whole of data is unsafe
                owner = target.value
                if isinstance(target, ast.Subscript) and isinstance(owner, ast.Name):
                    self.variables[f"{owner.id}[{ast.unparse(target.slice)}]"] = taint
                if isinstance(owner, ast.Name) and taint:
                    self.variables[owner.id] = merge(
                        self.variables.get(owner.id, {}),
                        add_step(taint, line, f"goes into {owner.id}"),
                    )

    # ---- values

    def taint_of(self, node: ast.expr | None) -> Taint:
        """The origins of a value. Dangerous calls inside of it are reported on the way."""
        match node:
            case None | ast.Constant() | ast.Lambda():
                return {}
            case ast.Name():
                return self.input_of(node) or self.variables.get(node.id, {})
            case ast.Attribute():
                return self.input_of(node) or self.taint_of(node.value)
            case ast.Call():
                return self.taint_of_call(node)
            case ast.Compare() | ast.UnaryOp(op=ast.Not()):
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.expr):
                        self.taint_of(child)
                return {}  # the answer is only yes or no
            case ast.IfExp():
                self.taint_of(node.test)
                answer = value_of(node.test, self.known)
                if answer is not UNKNOWN:
                    return self.taint_of(node.body if answer else node.orelse)
                return merge(self.taint_of(node.body), self.taint_of(node.orelse))
            case ast.Subscript():
                self.taint_of(node.slice)
                exact = self.variables.get(f"{ast.unparse(node.value)}[{ast.unparse(node.slice)}]")
                return self.taint_of(node.value) if exact is None else exact
            case ast.ListComp() | ast.SetComp() | ast.GeneratorExp() | ast.DictComp():
                for generator in node.generators:
                    self.assign(generator.target, self.taint_of(generator.iter), node.lineno)
                if isinstance(node, ast.DictComp):
                    return merge(self.taint_of(node.key), self.taint_of(node.value))
                return self.taint_of(node.elt)
            case _:  # text with {values}, a + b, lists, tuples, dicts ...
                return merge(
                    {},
                    *(
                        self.taint_of(c)
                        for c in ast.iter_child_nodes(node)
                        if isinstance(c, ast.expr)
                    ),
                )

    def taint_of_call(self, node: ast.Call) -> Taint:
        name = self.call_name(node.func)
        arguments = [self.taint_of(argument) for argument in node.args]
        keywords = {keyword.arg: self.taint_of(keyword.value) for keyword in node.keywords}
        self.check_danger(node, name, arguments, keywords)
        everything = merge({}, *arguments, *keywords.values())
        owner = self.owner_of(node)
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""

        direct = self.input_of(node.func)
        if direct:
            return direct
        if name in INPUT_CALLS:
            return {INPUT: ((node.lineno, f"input from {name}()"),)}
        if name in CLEANERS or name in HTML_CLEANERS or method in CLEAN_METHODS:
            return {}
        if name in self.summaries:
            return self.call_own_function(node, name, arguments, keywords)
        if method in ("append", "add", "extend", "insert", "update", "write", "set") and everything:
            self.assign(ast.Attribute(node.func.value, method), everything, node.lineno)
        if self.is_web and any(self.call_name(a) in REQUEST_NAMES for a in node.args):
            return {INPUT: ((node.lineno, f"{name}() reads the request"),)}
        if method in ("set", "get") and len(node.args) > 1 or method == "get" and node.args:
            keys = ", ".join(
                ast.unparse(a) for a in (node.args[:-1] if method == "set" else node.args[:2])
            )
            entry = f"{ast.unparse(node.func.value)}[{keys}]"
            if method == "set":
                self.variables[entry] = arguments[-1]
            elif entry in self.variables:
                return self.variables[entry]
        if name in PASS_ON or name.startswith(("base64.", "binascii.")):
            return everything
        if method in ("join", "format", "get", "getlist", "replace"):
            return merge(owner, everything if method in ("join", "format") else {})
        return owner

    def call_own_function(
        self, node: ast.Call, name: str, arguments: list[Taint], keywords: dict
    ) -> Taint:
        summary = self.summaries[name]
        given = dict(zip(summary.parameters, arguments, strict=False)) | keywords
        text = f"is given to {name}()"
        for parameter, taint in given.items():
            for danger in summary.dangers.get(parameter, []):
                self.report(
                    danger.rule_id, danger.node, add_step(taint, node.lineno, text), danger.way
                )
        result = {INPUT: summary.returns[INPUT]} if INPUT in summary.returns else {}
        returned = [given.get(p, {}) for p in summary.parameters if p in summary.returns]
        return merge(result, *(add_step(taint, node.lineno, text) for taint in returned))

    def owner_of(self, node: ast.Call) -> Taint:
        return self.taint_of(node.func.value) if isinstance(node.func, ast.Attribute) else {}

    # ---- dangerous calls

    def check_danger(
        self, node: ast.Call, name: str, arguments: list[Taint], keywords: dict
    ) -> None:
        first = arguments[0] if arguments else {}
        second = arguments[1] if len(arguments) > 1 else {}
        everything = merge({}, *arguments, *keywords.values())
        method = name.rpartition(".")[2] or getattr(node.func, "attr", "")
        in_shell = any(k.arg == "shell" and getattr(k.value, "value", True) for k in node.keywords)
        dangers = [
            ("CG101", name in ("eval", "exec", "compile"), first),
            ("CG102", name in ("os.system", "os.popen") or (name.startswith("subprocess.") and in_shell), first),
            ("CG103", method in ("execute", "executemany", "executescript", "raw") and "." in ast.unparse(node.func), first),
            ("CG105", name in ("pickle.loads", "pickle.load", "marshal.loads", "dill.loads", "yaml.unsafe_load"), first),
            ("CG111", name in FILE_CALLS, first),
            ("CG111", method in ("exists", "read_text", "read_bytes", "write_text", "unlink", "is_file", "iterdir")
             or (method == "open" and not arguments), self.owner_of(node)),
            ("CG112", name.partition(".")[0] in ("requests", "httpx") and method in HTTP_METHODS or name == "urllib.request.urlopen",
             keywords.get("url") or (merge({}, *arguments[:2]) if method == "request" else first)),
            ("CG113", method in ("render_template_string", "Markup", "HTMLResponse", "mark_safe"), first),
            ("CG117", method in ("xpath", "XPath"), first),
            ("CG117", name == "elementpath.select", second),
            ("CG118", method in ("search", "search_s", "search_ext_s") and "ldap" in self.libraries, everything),
            ("CG114", name in ("flask.redirect", "django.shortcuts.redirect") or method == "RedirectResponse", first),
        ]  # fmt: skip
        if name == "yaml.load" and "Safe" not in ast.unparse(node):
            dangers.append(("CG105", True, first))
        for rule_id, is_danger, taint in dangers:
            if is_danger and taint:
                self.report(rule_id, node, taint)

    def report(
        self, rule_id: str, node: ast.Call | ast.Return, taint: Taint, rest: tuple[Step, ...] = ()
    ) -> None:
        """Input of the user: save the problem. A parameter: remember it for the callers of this function."""
        if not rest:
            what = (
                "is returned as HTML"
                if isinstance(node, ast.Return)
                else f"reaches {ast.unparse(node.func)}()"
            )
            rest = ((node.lineno, what),)
        for origin, way in taint.items():
            line = rest[0][0]  # one line is enough for "goes into x" and "reaches y" together
            before = [s for s in way if s[0] != line or not s[1].startswith("goes into")]
            problem = Problem(rule_id, node, (*before, *rest))
            if origin == INPUT:
                if rule_id not in LOCAL_RULES and is_local(way[0][1]):
                    continue  # who types a command can open every file anyway
                self.problems.setdefault((rule_id, node.lineno, node.col_offset), problem)
                continue
            known = self.current.dangers.setdefault(origin, [])
            if all((p.rule_id, p.node) != (rule_id, node) for p in known):
                known.append(problem)
