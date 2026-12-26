"""CodeGuard on the command line, for example before a commit or in GitHub Actions.

    python -m app.check ../my-project                  # list the findings
    python -m app.check ../my-project --fix            # repair what can be repaired
    python -m app.check . --fail-on high --sarif result.sarif

The exit code is 1 when there is a finding with this severity or a worse one, so a build stops.
It needs no database and no account.
"""

import argparse
import json
import sys
from pathlib import Path

from app.analysis.files import analyze, fix_everything, is_supported
from app.analysis.paths import is_ignored
from app.analysis.sarif import make_sarif

SEVERITIES = ["critical", "high", "medium", "low"]


def find_files(folder: Path) -> list[Path]:
    if folder.is_file():
        return [folder]
    files = (p for p in sorted(folder.rglob("*")) if p.is_file())
    return [p for p in files if is_supported(p.name) and not is_ignored(str(p.relative_to(folder)))]


def main() -> int:
    parser = argparse.ArgumentParser(prog="codeguard", description=__doc__.splitlines()[0])
    parser.add_argument("path", type=Path)
    parser.add_argument("--fail-on", choices=SEVERITIES, default="high")
    parser.add_argument("--fix", action="store_true", help="change the files")
    parser.add_argument("--sarif", type=Path, help="also write the result to this file")
    options = parser.parse_args()
    if not options.path.exists():
        parser.error(f"{options.path} does not exist")

    findings, fixed = [], 0
    base = options.path if options.path.is_dir() else options.path.parent
    for file in find_files(options.path):
        name = file.relative_to(base).as_posix()
        content = file.read_bytes().decode("utf-8", "replace")
        if options.fix and name.endswith(".py"):
            better, count = fix_everything(name, content)
            if count:
                file.write_bytes(better.encode())
                content, fixed = better, fixed + count
        _, found, error = analyze(name, content)
        if error:
            print(f"{name}: {error}", file=sys.stderr)
        for f in found:
            findings.append(
                {
                    "rule_id": f.rule.id,
                    "severity": f.severity,
                    "message": f.message,
                    "path": name,
                    "line": f.line,
                    "way": f.way,
                }
            )

    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["path"], f["line"]))
    for f in findings:
        print(f"{f['path']}:{f['line']}  {f['severity']:8}  {f['rule_id']}  {f['message']}")
        for line, text in f["way"]:
            print(f"      line {line}: {text}")
    if options.sarif:
        options.sarif.write_text(json.dumps(make_sarif(findings), indent=2))
    print(f"\n{len(findings)} findings" + (f", {fixed} repaired" if options.fix else ""))
    limit = SEVERITIES.index(options.fail_on)
    return int(any(SEVERITIES.index(f["severity"]) <= limit for f in findings))


if __name__ == "__main__":
    sys.exit(main())
