"""Path rules shared by the dataset miner and the live scanner."""

from pathlib import PurePosixPath

IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".tox",
        ".nox",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        "site-packages",
        "build",
        "dist",
        ".eggs",
        ".mypy_cache",
        "__MACOSX",
    }
)
_NON_PRODUCTION_DIRS = frozenset(
    {"test", "tests", "testing", "docs", "doc", "examples", "example", "benchmarks", "scripts",
     "_vendor", "vendor", "extras"}
)  # fmt: skip


def is_ignored(path: str) -> bool:
    return any(part in IGNORED_DIRS for part in PurePosixPath(path).parts[:-1])


def is_production_code(path: str) -> bool:
    """Tests, docs and vendored code were left out of training, so they are not risk-scored."""
    p = PurePosixPath(path)
    if any(part.lower() in _NON_PRODUCTION_DIRS for part in p.parts[:-1]):
        return False
    return not (p.name.startswith("test_") or p.name.endswith("_test.py") or p.name in
                {"conftest.py", "setup.py"})  # fmt: skip
