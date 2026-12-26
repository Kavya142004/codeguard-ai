"""Tests the security rules with the OWASP Benchmark for Python.

https://github.com/OWASP-Benchmark/BenchmarkPython has 1,230 small web pages. About a third of
them really have a security problem, the others only look like it. The rules were developed with
the pages with an even number and are measured with the others.

    git clone https://github.com/OWASP-Benchmark/BenchmarkPython /tmp/benchmark
    python -m tools.owasp_benchmark /tmp/benchmark
"""

import csv
import json
import sys
from collections import Counter
from pathlib import Path

from app.analysis.files import analyze

RULE_FOR = {
    "cmdi": ("CG102", "Shell command injection"),
    "codeinj": ("CG101", "Code execution"),
    "deserialization": ("CG105", "Unsafe deserialization"),
    "hash": ("CG106", "Weak hash"),
    "ldapi": ("CG118", "LDAP injection"),
    "pathtraver": ("CG111", "Path traversal"),
    "redirect": ("CG114", "Open redirect"),
    "securecookie": ("CG115", "Cookie without Secure"),
    "sqli": ("CG103", "SQL injection"),
    "trustbound": (None, "Trust boundary (no rule yet)"),
    "weakrand": ("CG110", "Predictable random values"),
    "xpathi": ("CG117", "XPath injection"),
    "xss": ("CG113", "Cross-site scripting"),
    "xxe": ("CG116", "XML external entities"),
}
WITHOUT_WAY = {"CG106", "CG110", "CG115", "CG116"}  # the call alone is the problem


def is_reported(code: str, rule_id: str | None) -> bool:
    """For injection problems only findings count where we can show the way of the input."""
    _, findings, _ = analyze("page.py", code)
    return any(f.rule.id == rule_id and (f.way or rule_id in WITHOUT_WAY) for f in findings)


def main() -> None:
    folder = Path(sys.argv[1])
    with open(next(folder.glob("expectedresults-*.csv"))) as file:
        rows = [row for row in csv.reader(file) if row[0].startswith("BenchmarkTest")]
    results = {}
    for part, remainder in (("development", 0), ("test", 1)):
        counts: dict[str, Counter] = {category: Counter() for category in RULE_FOR}
        for name, category, is_real, _ in rows:
            if int(name[-5:]) % 2 != remainder:
                continue
            code = (folder / "testcode" / f"{name}.py").read_text()
            kind = "real" if is_real == "true" else "harmless"
            counts[category][kind] += 1
            counts[category][f"{kind}_reported"] += is_reported(code, RULE_FOR[category][0])
        total = sum(counts.values(), Counter())
        results[part] = {
            "pages": total["real"] + total["harmless"],
            "found": round(total["real_reported"] / total["real"], 3),
            "false_alarms": round(total["harmless_reported"] / total["harmless"], 3),
            "categories": [
                {
                    "name": RULE_FOR[category][1],
                    "real": c["real"],
                    "found": c["real_reported"],
                    "harmless": c["harmless"],
                    "false_alarms": c["harmless_reported"],
                }
                for category, c in counts.items()
            ],
        }
        print(part, results[part]["found"], results[part]["false_alarms"])
    Path("app/analysis/data/benchmark.json").write_text(json.dumps(results, indent=1))


if __name__ == "__main__":
    main()
