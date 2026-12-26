"""SARIF is the standard format for code scanners. GitHub shows it in pull requests."""

from collections.abc import Iterable

from app.analysis.rules import RULES

LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def location(path: str, line: int) -> dict:
    return {
        "physicalLocation": {"artifactLocation": {"uri": path}, "region": {"startLine": line}},
    }


def make_sarif(findings: Iterable[dict]) -> dict:
    """Each finding has rule_id, severity, message, path, line, way and maybe a fingerprint."""
    rules = [
        {
            "id": rule.id,
            "name": rule.name,
            "shortDescription": {"text": rule.name},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.suggestion},
        }
        for rule in RULES.values()
    ]
    results = []
    for finding in findings:
        path = finding["path"]
        result = {
            "ruleId": finding["rule_id"],
            "level": LEVELS[finding["severity"]],
            "message": {"text": finding["message"]},
            "locations": [location(path, finding["line"])],
        }
        if finding.get("fingerprint"):
            result["partialFingerprints"] = {"codeguard/v1": finding["fingerprint"]}
        if finding["way"]:
            steps = [
                {"location": location(path, line) | {"message": {"text": text}}}
                for line, text in finding["way"]
            ]
            result["codeFlows"] = [{"threadFlows": [{"locations": steps}]}]
        results.append(result)
    driver = {"name": "CodeGuard AI", "rules": rules}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": driver}, "results": results}],
    }
