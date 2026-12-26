"""Runs a scan: read the source, check every file, score it and save the results."""

import hashlib
import logging
from collections import Counter
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.analysis.files import analyze
from app.analysis.history import RepoHistory
from app.analysis.metrics import FunctionMetrics
from app.analysis.paths import is_production_code
from app.analysis.rules import RawFinding
from app.db.models import (
    SEVERITIES,
    Decision,
    Finding,
    FunctionResult,
    Project,
    Scan,
    SourceFile,
    User,
)
from app.ml.predictor import predict_risks
from app.services.notifications import notify
from app.services.sources import (
    SourceError,
    decode,
    download_github,
    load_github_history,
    parse_github_url,
    read_zip,
)

logger = logging.getLogger(__name__)
MAX_ATTEMPTS = 3
STUCK_AFTER = timedelta(minutes=10)
PENALTY = {"critical": 10, "high": 5, "medium": 2, "low": 0.5}
SIZE_RULES = {"CG301", "CG302", "CG303", "CG304"}


def quality_score(counts: dict[str, int], lines: int) -> float:
    """100 means no findings. The penalty depends on findings per 1,000 lines, so large
    and small projects are treated the same. Very small files count as 200 lines."""
    penalty = sum(PENALTY[severity] * counts.get(severity, 0) for severity in SEVERITIES)
    per_1000_lines = penalty / (max(lines, 200) / 1000)
    return round(100 / (1 + per_1000_lines / 60), 1)


def make_fingerprint(path: str, function: str, finding: RawFinding, code: str, copy: int) -> str:
    """The line number is not part of it, so adding a line above does not make an old
    problem look new. ``copy`` separates identical lines in the same function."""
    # Messages of size rules contain a number that changes often, so leave out the code.
    text = "" if finding.rule.id in SIZE_RULES else " ".join(code.split())
    key = "|".join([finding.rule.id, path, function, finding.symbol, text, str(copy)])
    return hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:40]


def analyze_file(path: str, content: str) -> dict:
    """Analyze one file and give every finding its code line and its fingerprint."""
    functions, findings, error = analyze(path, content)
    lines = content.splitlines()
    copies: Counter = Counter()
    results = []
    for finding in findings:
        code = lines[finding.line - 1].strip() if finding.line <= len(lines) else ""
        function = enclosing_function(functions, finding.line)
        same = (finding.rule.id, function, finding.symbol, code)
        fingerprint = make_fingerprint(path, function, finding, code, copies[same])
        copies[same] += 1
        results.append((finding, code[:200], fingerprint))
    return {"error": error, "functions": functions, "findings": results}


def enclosing_function(functions: list[FunctionMetrics], line: int) -> str:
    around = [f for f in functions if f.start_line <= line <= f.end_line]
    return max(around, key=lambda f: f.start_line).qualname if around else ""


def load_source(scan: Scan) -> tuple[dict[str, str], RepoHistory | None]:
    if scan.source == "snippet":
        return {scan.source_name: decode(scan.payload)}, None
    if scan.source == "zip":
        return read_zip(scan.payload), None
    owner, name = parse_github_url(scan.source_name)
    return download_github(owner, name), load_github_history(owner, name)


def previous_fingerprints(db: Session, scan: Scan) -> set[str] | None:
    """Findings of the last finished scan of the same source, or None for the first scan."""
    query = select(Scan.id).where(
        Scan.project_id == scan.project_id, Scan.status == "completed", Scan.source == scan.source
    )
    if scan.source != "zip":  # zip files of the same project often have new names
        query = query.where(Scan.source_name == scan.source_name)
    previous = db.scalar(query.order_by(Scan.created_at.desc()).limit(1))
    if previous is None:
        return None
    return set(db.scalars(select(Finding.fingerprint).where(Finding.scan_id == previous)))


def show_progress(db: Session, scan: Scan, step: str, percent: int) -> None:
    """The website shows it live. Nothing else was changed yet, so we can save it right away."""
    scan.step, scan.progress = step, percent
    db.commit()


def run_scan(db: Session, scan: Scan) -> None:
    show_progress(db, scan, "Loading the code", 5)
    files, history = load_source(scan)
    analyzed = []
    for number, (path, content) in enumerate(files.items()):
        if number % 20 == 0:
            percent = 20 + 60 * number // len(files)
            show_progress(db, scan, f"Checking {len(files)} files", percent)
        analyzed.append((path, content, analyze_file(path, content)))
    show_progress(db, scan, "Predicting risks and saving", 85)

    before = previous_fingerprints(db, scan)
    found_now: set[str] = set()
    to_predict: list[FunctionResult] = []
    features: list[dict] = []

    for path, content, result in analyzed:
        file = SourceFile(
            scan_id=scan.id, path=path, content=content, lines=len(content.splitlines()),
            findings=len(result["findings"]), parse_error=result["error"],
        )  # fmt: skip
        db.add(file)
        db.flush()
        for finding, code, fingerprint in result["findings"]:
            found_now.add(fingerprint)
            db.add(
                Finding(
                    scan_id=scan.id, file_id=file.id, rule_id=finding.rule.id,
                    category=finding.rule.category, severity=finding.severity,
                    line=finding.line, message=finding.message[:400], code=code,
                    way=[list(step) for step in finding.way],
                    fingerprint=fingerprint, is_new=before is not None and fingerprint not in before,
                )
            )  # fmt: skip
        for function in result["functions"]:
            row = FunctionResult(
                scan_id=scan.id, file_id=file.id, name=function.qualname[:300],
                start_line=function.start_line, end_line=function.end_line,
                complexity=function.features["cyclomatic"], sloc=function.features["sloc"],
                max_nesting=function.features["max_nesting"],
            )  # fmt: skip
            db.add(row)
            # Without history the model is not better than counting lines, so we do not
            # show a prediction. Tests and docs were not part of the training data.
            if history and path.endswith(".py") and is_production_code(path):
                to_predict.append(row)
                features.append(function.features | history.features(path, function.qualname))
        scan.lines += file.lines
        scan.functions += len(result["functions"])

    for row, risk in zip(to_predict, predict_risks(features), strict=True):
        row.risk_probability, row.risk_percentile = risk["probability"], risk["percentile"]
        row.risk_level, row.reasons = risk["level"], risk["reasons"]

    scan.files = len(files)
    scan.has_history = history is not None
    scan.high_risk_functions = sum(row.risk_level == "high" for row in to_predict)
    if before is not None:
        scan.new_findings = len(found_now - before)
        scan.fixed_findings = len(before - found_now)
    scan.status, scan.payload, scan.finished_at = "completed", None, datetime.now(UTC)
    scan.step, scan.progress = "Finished", 100
    db.flush()
    update_score(db, scan)


def update_score(db: Session, scan: Scan) -> None:
    """Count the open findings and calculate score and quality gate. Also used after a
    decision, because accepted findings and false positives no longer count."""
    decided = select(Decision.fingerprint).where(Decision.project_id == scan.project_id)
    rows = db.execute(
        select(Finding.severity, func.count())
        .where(Finding.scan_id == scan.id, Finding.fingerprint.not_in(decided))
        .group_by(Finding.severity)
    )
    counts = {severity: count for severity, count in rows}
    for severity in SEVERITIES:
        setattr(scan, severity, counts.get(severity, 0))
    scan.score = quality_score(counts, scan.lines)
    minimum = db.get(Project, scan.project_id).minimum_score
    scan.passed = scan.score >= minimum and scan.critical == 0


def claim_next_scan(db: Session) -> Scan | None:
    """Take the oldest waiting scan. SKIP LOCKED means that two workers never wait for
    each other and never get the same scan. Scans that got stuck are taken again."""
    now = datetime.now(UTC)
    stuck = (Scan.status == "running") & (Scan.started_at < now - STUCK_AFTER)
    scan = db.scalar(
        select(Scan)
        .where(or_(Scan.status == "queued", stuck))
        .order_by(Scan.created_at)
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    if scan:
        scan.status, scan.started_at = "running", now
        scan.attempts += 1
        db.commit()
    return scan


def process_next_scan(db: Session) -> bool:
    """Run one scan from the queue. Returns False when there is nothing to do."""
    scan = claim_next_scan(db)
    if scan is None:
        return False
    scan_id = scan.id
    try:
        run_scan(db, scan)
        db.commit()
    except Exception as error:
        db.rollback()
        scan = db.get(Scan, scan_id)
        if scan is None:  # the project was deleted while we were working
            return True
        temporary = isinstance(error, httpx.HTTPError) and scan.attempts < MAX_ATTEMPTS
        if not isinstance(error, (SourceError, httpx.HTTPError)):
            logger.exception("Scan %s failed", scan_id)
        if temporary:
            scan.status = "queued"
        else:
            scan.status, scan.payload = "failed", None
            scan.finished_at = datetime.now(UTC)
            is_known = isinstance(error, SourceError)
            scan.error = str(error) if is_known else "The scan failed. Please try again."
        db.commit()
    tell_owner(db, scan)
    return True


def tell_owner(db: Session, scan: Scan) -> None:
    project = db.get(Project, scan.project_id)
    owner = db.get(User, project.owner_id)
    link = f"/app/scans/{scan.id}"
    if scan.status == "failed":
        notify(db, owner, f"Scan of {project.name} failed", scan.error, link)
    elif scan.status == "completed":
        result = "passed" if scan.passed else "did not pass"
        body = f"Score {scan.score:g}, {scan.critical} critical and {scan.high} high findings."
        notify(db, owner, f"{project.name} {result} the quality gate", body, link)
    db.commit()
