"""Finds packages with known vulnerabilities in requirements.txt and pyproject.toml.

Only fixed versions (``name==1.2.3``) can be checked: for ``name>=1.0`` nobody knows which version is installed. The list
of vulnerabilities comes from the Python Packaging Advisory Database, see ``tools/update_advisories.py``.
"""

import gzip
import json
import re
from collections.abc import Iterator
from functools import lru_cache
from pathlib import Path, PurePosixPath

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from app.analysis.rules import RULES, RawFinding

DATA = Path(__file__).parent / "data" / "advisories.json.gz"
QUOTED = re.compile(r"""["']([A-Za-z0-9][^"']*==[^"']+)["']""")


@lru_cache
def load_advisories() -> dict:
    return json.loads(gzip.decompress(DATA.read_bytes()))


def is_dependency_file(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    return name == "pyproject.toml" or (name.startswith("requirements") and name.endswith(".txt"))


def pinned_packages(path: str, content: str) -> Iterator[tuple[int, str, Version]]:
    """Yields (line, name, version)."""
    for number, line in enumerate(content.splitlines(), start=1):
        if path.endswith(".toml"):
            candidates = QUOTED.findall(line)
        else:
            candidates = [line.partition(" #")[0].partition(" --")[0].strip(" \\")]
        for candidate in candidates:
            try:
                requirement = Requirement(candidate)
                pins = [s.version for s in requirement.specifier if s.operator == "=="]
                if pins:
                    yield number, canonicalize_name(requirement.name), Version(pins[0])
            except (InvalidRequirement, InvalidVersion):
                continue  # a comment, an option like "-r other.txt" or "==1.*"


def is_affected(version: Version, advisory: dict) -> bool:
    if str(version) in advisory["versions"]:
        return True
    for start, fixed, last in advisory["ranges"]:
        try:
            after_start = version >= Version(start)
            before_end = version < Version(fixed) if fixed else not last or version <= Version(last)
        except InvalidVersion:
            continue
        if after_start and before_end:
            return True
    return False


def safe_version(version: Version, advisories: list[dict]) -> str | None:
    """The smallest version in which all of these problems are fixed."""
    needed = []
    for advisory in advisories:
        fixes = [Version(fixed) for _, fixed, _ in advisory["ranges"] if fixed]
        later = [fix for fix in fixes if fix > version]
        if not later:
            return None
        needed.append(min(later))
    return str(max(needed))


def check_dependencies(path: str, content: str) -> list[RawFinding]:
    findings = []
    for line, name, version in pinned_packages(path, content):
        problems = [
            a for a in load_advisories()["packages"].get(name, []) if is_affected(version, a)
        ]
        if not problems:
            continue
        better = safe_version(version, problems)
        ids = ", ".join(p["id"] for p in problems[:3]) + (
            f" and {len(problems) - 3} more" if len(problems) > 3 else ""
        )
        advice = f"Fixed in {better}." if better else "There is no fixed version yet."
        message = f"{name} {version} has {len(problems)} known problem{'s' * (len(problems) > 1)}: {ids}. {advice}"
        findings.append(
            RawFinding(RULES["CG401"], line, 1, line, f"{message} {problems[0]['text']}", name)
        )
    return findings
