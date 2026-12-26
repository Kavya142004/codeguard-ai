"""Analyzes one file, whatever language it is. Used by the website, the command line and the MCP server."""

import ast
import warnings
from collections import Counter
from pathlib import PurePosixPath

from app.analysis.dependencies import check_dependencies, is_dependency_file
from app.analysis.fixes import fix_finding
from app.analysis.javascript import LANGUAGES, JavaScriptAnalysis
from app.analysis.metrics import FunctionMetrics, analyze_functions
from app.analysis.rules import RawFinding, RuleEngine


def is_supported(path: str) -> bool:
    suffix = PurePosixPath(path).suffix
    is_minified = path.endswith((".min.js", ".d.ts"))
    return is_dependency_file(path) or suffix == ".py" or (suffix in LANGUAGES and not is_minified)


def analyze(path: str, content: str) -> tuple[list[FunctionMetrics], list[RawFinding], str | None]:
    """Returns the functions, the findings and an error text when the file cannot be read."""
    try:
        if is_dependency_file(path):
            return [], check_dependencies(path, content), None
        if path.endswith(".py"):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", SyntaxWarning)
                tree = ast.parse(content)
            functions = analyze_functions(tree, content)
            return functions, RuleEngine(tree, content, functions).run(), None
        script = JavaScriptAnalysis(path, content)
        functions = script.functions()
        return functions, script.run(functions), None
    except SyntaxError as error:
        return [], [], f"Line {error.lineno}: {error.msg}"[:300]
    except (RecursionError, MemoryError, ValueError):
        return [], [], "The code is nested too deeply."


def fix_file(path: str, content: str, rule_id: str, line: int) -> str | None:
    """The file with this finding fixed, or None when there is no safe automatic fix."""

    def count(text: str) -> dict[str, int] | None:
        _, findings, error = analyze(path, text)
        return None if error else Counter(f.rule.id for f in findings)

    return fix_finding(content, rule_id, line, count) if path.endswith(".py") else None


def fix_everything(
    path: str, content: str, skip: set[tuple[str, int]] = frozenset()
) -> tuple[str, int]:
    """Fixes all findings, from the last line to the first, so the lines above keep their numbers.
    ``skip`` has the rule and line of findings that the user accepted."""
    fixed = 0
    _, findings, _ = analyze(path, content)
    for finding in reversed(findings):
        if (finding.rule.id, finding.line) not in skip:
            better = fix_file(path, content, finding.rule.id, finding.line)
            if better is not None:
                content, fixed = better, fixed + 1
    return content, fixed
