"""Git history features: what happened to a file and to one function in the 12 months before a date.

Git writes the name of the function next to every changed block when it knows the language:

    @@ -120,2 +121,3 @@ def send_request(self, url):

So one ``git log`` is enough to count the changes and bug fixes of each function.
Shared by ``ml/mine.py`` and the live scanner.
"""

from __future__ import annotations

import math
import re
import subprocess
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

FILE_FEATURES: tuple[str, ...] = (
    "h_commits",
    "h_fixes",
    "h_authors",
    "h_days_since_change",
    "h_recent_commits",
    "h_recent_fixes",
    "h_commit_share",
    "h_fix_ratio",
)
FUNCTION_FEATURES: tuple[str, ...] = (
    "f_commits",
    "f_fixes",
    "f_authors",
    "f_days_since_change",
    "f_recent_commits",
    "f_recent_fixes",
)
HISTORY_FEATURES = FILE_FEATURES + FUNCTION_FEATURES
WINDOW_DAYS = 365
_HALF_LIFE_DAYS = 90
_MAX_FILES_PER_COMMIT = 100  # mass reformatting says nothing about one file
_ATTRIBUTES = Path(__file__).with_name("gitattributes")  # tells Git that *.py is Python

_FIX = re.compile(r"\b(fix(e[sd])?|bug|bugfix|regression|crash(e[sd])?|defect)\b", re.I)
_NOT_FIX = re.compile(
    r"\b(typos?|docs?|documentation|docstrings?|changelog|lint(ing)?|flake8|mypy|typing|"
    r"type (hint|annotation)s?|spelling|formatting|whitespace|tests?|ci|comments?|"
    r"release notes?|warnings?|links?|merge)\b",
    re.I,
)
_BLOCK = re.compile(r"^@@ .*? @@\s*(?:async\s+)?def (\w+)")
_CHANGED_DEF = re.compile(r"^[+-]\s*(?:async\s+)?def (\w+)")


def is_bug_fix(subject: str) -> bool:
    return bool(_FIX.search(subject)) and not _NOT_FIX.search(subject)


@dataclass(slots=True)
class _Stats:
    commits: int = 0
    fixes: int = 0
    recent_commits: float = 0.0
    recent_fixes: float = 0.0
    last_change_days: float = WINDOW_DAYS
    authors: set[str] = field(default_factory=set)

    def add(self, author: str, age: float, fix: bool) -> None:
        weight = math.exp(-math.log(2) * age / _HALF_LIFE_DAYS)
        self.commits += 1
        self.fixes += fix
        self.recent_commits += weight
        self.recent_fixes += weight * fix
        self.last_change_days = min(self.last_change_days, age)
        self.authors.add(author)


class RepoHistory:
    def __init__(self) -> None:
        self.files: dict[str, _Stats] = defaultdict(_Stats)
        self.functions: dict[tuple[str, str], _Stats] = defaultdict(_Stats)
        self.n_commits = 0

    def features(self, path: str, function: str) -> dict[str, float]:
        """``function`` can be "Class.method". Git only knows the last part of the name."""
        file = self.files.get(path) or _Stats()
        own = self.functions.get((path, function.rpartition(".")[2])) or _Stats()
        return {
            "h_commits": file.commits,
            "h_fixes": file.fixes,
            "h_authors": len(file.authors),
            "h_days_since_change": round(file.last_change_days, 1),
            "h_recent_commits": round(file.recent_commits, 3),
            "h_recent_fixes": round(file.recent_fixes, 3),
            "h_commit_share": round(file.commits / max(self.n_commits, 1), 5),
            "h_fix_ratio": round(file.fixes / max(file.commits, 1), 3),
            "f_commits": own.commits,
            "f_fixes": own.fixes,
            "f_authors": len(own.authors),
            "f_days_since_change": round(own.last_change_days, 1),
            "f_recent_commits": round(own.recent_commits, 3),
            "f_recent_fixes": round(own.recent_fixes, 3),
        }


def read_commits(log: Iterator[str]) -> Iterator[tuple[str, dict[str, set[str]]]]:
    """Yields the header of each commit and {changed file: changed functions}."""
    header, changed, path = "", {}, ""
    for line in log:
        if line.startswith("\x1e"):
            if header:
                yield header, changed
            header, changed = line[1:], {}
        elif line.startswith("diff --git "):
            path = line.rpartition(" b/")[2]
            changed[path] = set()
        elif match := _BLOCK.match(line) or _CHANGED_DEF.match(line):
            changed[path].add(match[1])
    if header:
        yield header, changed


def read_history(repo: Path, until: datetime, rev: str = "HEAD", timeout: int = 120) -> RepoHistory:
    since = until - timedelta(days=WINDOW_DAYS)
    out = subprocess.run(
        ["git", "-C", str(repo), "-c", f"core.attributesFile={_ATTRIBUTES}", "log", "--patch",
         "--unified=0", "--no-color", "--no-ext-diff", "--no-merges", "--no-renames",
         f"--since={since.isoformat()}", f"--until={until.isoformat()}",
         "--format=%x1e%ct%x1f%ae%x1f%s", rev, "--", "*.py"],
        capture_output=True, check=True, timeout=timeout,
    ).stdout.decode("utf-8", "replace")  # fmt: skip

    history = RepoHistory()
    for header, changed in read_commits(iter(out.split("\n"))):
        if not changed or len(changed) > _MAX_FILES_PER_COMMIT:
            continue
        timestamp, author, subject = header.split("\x1f", 2)
        age = max((until.timestamp() - int(timestamp)) / 86400, 0.0)
        fix = is_bug_fix(subject)
        history.n_commits += 1
        for path, functions in changed.items():
            history.files[path].add(author, age, fix)
            for name in functions:
                history.functions[path, name].add(author, age, fix)
    return history
