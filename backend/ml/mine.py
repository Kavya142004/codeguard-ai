"""Build a function-level defect dataset from real Git history.

For every repository and every yearly snapshot date T:
  * each production function that exists at T becomes one row: static metrics plus the
    Git history of the file and of the function in the 12 months BEFORE T;
  * its label is 1 when a bug-fix commit in the 12 months AFTER T modified it.

Features come only from the past and labels only from the future of T, so there is
no temporal leakage. Usage:

    python -m ml.mine --repos-dir /path/to/bare/clones --out ml/data/functions.csv.gz
"""

from __future__ import annotations

import argparse
import ast
import csv
import gzip
import re
import subprocess
import warnings
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from app.analysis.history import HISTORY_FEATURES, is_bug_fix, read_history
from app.analysis.metrics import FEATURE_NAMES, analyze_functions, iter_functions
from app.analysis.paths import is_ignored, is_production_code

warnings.filterwarnings("ignore", category=SyntaxWarning)

YEARS = range(2017, 2026)
MAX_FILES_PER_FIX = 10  # larger commits are usually refactors that mention "fix"

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+")


def git(repo: Path, *args: str) -> str:
    out = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=True)
    return out.stdout.decode("utf-8", "replace")


class BlobReader:
    """Keeps one ``git cat-file --batch`` process alive instead of forking per file."""

    def __init__(self, repo: Path) -> None:
        self.proc = subprocess.Popen(
            ["git", "-C", str(repo), "cat-file", "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )

    def read(self, spec: str) -> str | None:
        self.proc.stdin.write(spec.encode() + b"\n")
        self.proc.stdin.flush()
        header = self.proc.stdout.readline().split()
        if header[-1] == b"missing" or len(header) != 3:
            return None
        data = self.proc.stdout.read(int(header[2]) + 1)[:-1]
        return data.decode("utf-8", "replace")

    def close(self) -> None:
        self.proc.stdin.close()
        self.proc.wait()


def parse(source: str | None) -> ast.Module | None:
    if source is None:
        return None
    try:
        return ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return None


def fixed_functions(repo: Path, blobs: BlobReader, year: int) -> tuple[set, int]:
    """Functions whose pre-fix version was modified by a bug-fix commit during ``year``."""
    log = git(repo, "log", "--no-merges", f"--since={year}-01-01T00:00:00Z",
              f"--until={year + 1}-01-01T00:00:00Z", "--format=%H%x09%P%x09%s", "HEAD")  # fmt: skip
    touched: set[tuple[str, str]] = set()
    n_fixes = 0
    for line in log.splitlines():
        sha, parent, subject = line.split("\t", 2)
        if not parent or not is_bug_fix(subject):
            continue
        diff = git(repo, "diff", "-U0", "--no-renames", "--no-color", parent, sha, "--", "*.py")
        hunks: dict[str, list[tuple[int, int]]] = defaultdict(list)
        path = None
        for row in diff.splitlines():
            if row.startswith("--- "):
                path = row[6:] if row.startswith("--- a/") else None
            elif path and (match := HUNK.match(row)):
                start, count = int(match[1]), int(match[2] or 1)
                # A pure insertion has count 0 and lands after line ``start``.
                hunks[path].append((start, start + max(count - 1, 0)))
        hunks = {p: h for p, h in hunks.items() if is_production_code(p)}
        if not hunks or len(hunks) > MAX_FILES_PER_FIX:
            continue
        n_fixes += 1
        for file_path, ranges in hunks.items():
            tree = parse(blobs.read(f"{parent}:{file_path}"))
            if tree is None:
                continue
            for name, node, _ in iter_functions(tree):
                if any(a <= node.end_lineno and b >= node.lineno for a, b in ranges):
                    touched.add((file_path, name))
    return touched, n_fixes


def mine_year(task: tuple[Path, int]) -> tuple[str, int, list[list]]:
    repo, year = task
    name = repo.name.removesuffix(".git")
    rows: list[list] = []
    commit = git(repo, "rev-list", "-1", f"--before={year}-01-01T00:00:00Z", "HEAD").strip()
    if not commit:
        return name, year, rows
    blobs = BlobReader(repo)
    buggy, n_fixes = fixed_functions(repo, blobs, year)
    # With almost no fix activity the "clean" labels would be meaningless.
    paths = git(repo, "ls-tree", "-r", "--name-only", commit).splitlines() if n_fixes >= 5 else []
    history = read_history(repo, datetime(year, 1, 1, tzinfo=UTC), commit)
    for path in paths:
        if not path.endswith(".py") or is_ignored(path) or not is_production_code(path):
            continue
        source = blobs.read(f"{commit}:{path}")
        tree = parse(source)
        if tree is None:
            continue
        seen = set()
        for fn in analyze_functions(tree, source):
            if fn.qualname in seen:  # e.g. property getter/setter pairs, overloads
                continue
            seen.add(fn.qualname)
            past = history.features(path, fn.qualname)
            label = int((path, fn.qualname) in buggy)
            rows.append(
                [
                    name,
                    year,
                    path,
                    fn.qualname,
                    *(fn.features[f] for f in FEATURE_NAMES),
                    *(past[f] for f in HISTORY_FEATURES),
                    label,
                ]
            )
    blobs.close()
    return name, year, rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repos-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=Path("ml/data/functions.csv.gz"))
    parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args()

    repos = sorted(args.repos_dir.glob("*.git"))
    with ProcessPoolExecutor(args.jobs) as pool, gzip.open(args.out, "wt", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            ["repo", "year", "path", "function", *FEATURE_NAMES, *HISTORY_FEATURES, "buggy"]
        )
        # One task per (repository, year) so a huge repository cannot serialise the run.
        tasks = [(repo, year) for repo in repos for year in YEARS]
        for name, year, rows in pool.map(mine_year, tasks):
            print(
                f"{name:12} {year} rows={len(rows):6} buggy={sum(r[-1] for r in rows)}", flush=True
            )
            for row in rows:
                writer.writerow([f"{v:.4g}" if isinstance(v, float) else v for v in row])


if __name__ == "__main__":
    main()
