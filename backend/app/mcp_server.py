"""MCP server: lets AI assistants use CodeGuard as a tool.

MCP (Model Context Protocol) is an open standard. The assistant starts this program and they
talk over standard input and output. Example for the settings of an assistant:

    {"mcpServers": {"codeguard": {"command": "python", "args": ["-m", "app.mcp_server"],
                                  "cwd": "/path/to/codeguard/backend"}}}

The tools only read the text they get. They never open files and never run the code.
"""

from dataclasses import asdict
from typing import Any

from mcp.server.mcpserver import MCPServer

from app.analysis.files import analyze, fix_everything, is_supported
from app.analysis.fixes import make_patch
from app.analysis.rules import RULES

server = MCPServer("codeguard", instructions="Checks Python, JavaScript and TypeScript code.")
MAX_CHARACTERS = 500_000


def check_input(filename: str, code: str) -> None:
    if not is_supported(filename):
        raise ValueError("Supported are Python, JavaScript, TypeScript and requirements.txt.")
    if len(code) > MAX_CHARACTERS:
        raise ValueError("The file is too large.")


@server.tool()
def check_code(filename: str, code: str) -> dict[str, Any]:
    """Find security problems and bugs in one file. For security problems, "way" shows how
    input of a user gets to the dangerous line."""
    check_input(filename, code)
    _, findings, error = analyze(filename, code)
    return {
        "error": error,
        "findings": [
            {
                "rule": f.rule.id,
                "name": f.rule.name,
                "severity": f.severity,
                "line": f.line,
                "message": f.message,
                "suggestion": f.rule.suggestion,
                "way": [f"line {line}: {text}" for line, text in f.way],
            }
            for f in findings
        ],
    }


@server.tool()
def fix_code(filename: str, code: str) -> dict[str, Any]:
    """Repair the findings that have one clear solution. Returns the new code and a patch."""
    check_input(filename, code)
    fixed, count = fix_everything(filename, code)
    return {"repaired": count, "code": fixed, "patch": make_patch(filename, code, fixed)}


@server.tool()
def explain_rule(rule_id: str) -> dict[str, Any]:
    """Explain a rule, for example CG103."""
    if rule_id not in RULES:
        raise ValueError(f"Unknown rule. Known rules: {', '.join(RULES)}")
    return asdict(RULES[rule_id])


if __name__ == "__main__":
    server.run()
