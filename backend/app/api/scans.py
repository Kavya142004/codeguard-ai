import asyncio
import csv
import io
import json
import uuid
from collections import defaultdict
from typing import Annotated, Literal

from fastapi import APIRouter, File, Query, Response, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import case, or_, select
from sqlalchemy.orm import joinedload, undefer

from app.analysis.files import fix_everything, fix_file
from app.analysis.fixes import FIXES, make_patch
from app.analysis.rules import RULES
from app.analysis.sarif import make_sarif
from app.api.deps import CurrentUser, Db, PageParams, paginate, search_pattern
from app.api.projects import ScanSummary, get_project
from app.api.schemas import ApiModel, Page
from app.core.cache import check_rate_limit
from app.core.config import get_settings
from app.core.errors import AppError, NotFound
from app.db.models import SEVERITIES, Decision, Finding, FunctionResult, Scan, SourceFile, User
from app.db.session import get_sessionmaker
from app.services.scanner import update_score

router = APIRouter(tags=["Scans"])
MAX_LIVE_SECONDS = 600
SEVERITY_ORDER = case({name: i for i, name in enumerate(SEVERITIES)}, value=Finding.severity)


class SnippetIn(BaseModel):
    filename: Annotated[
        str, StringConstraints(pattern=r"^[\w./-]{1,100}\.(py|js|jsx|mjs|cjs|ts|tsx|txt)$")
    ] = "snippet.py"
    code: Annotated[str, Field(min_length=1, max_length=200_000)]


class ScanDetail(ScanSummary):
    project_name: str
    minimum_score: int


class FindingOut(ApiModel):
    id: uuid.UUID
    file_id: uuid.UUID
    path: str
    line: int
    rule_id: str
    rule_name: str
    category: str
    severity: str
    message: str
    code: str
    way: list[tuple[int, str]]
    can_fix: bool
    suggestion: str
    cwe: str | None
    is_new: bool
    decision: str | None
    note: str


class FunctionOut(ApiModel):
    id: uuid.UUID
    file_id: uuid.UUID
    path: str
    name: str
    start_line: int
    end_line: int
    complexity: int
    sloc: int
    max_nesting: int
    risk_probability: float | None
    risk_percentile: float | None
    risk_level: str | None
    reasons: list | None


class FileRow(ApiModel):
    id: uuid.UUID
    path: str
    lines: int
    findings: int
    parse_error: str | None


class DecisionIn(BaseModel):
    status: Literal["open", "accepted", "false_positive"]
    note: Annotated[str, Field(max_length=300)] = ""


def get_scan(db: Db, user: User, scan_id: uuid.UUID) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise NotFound("Scan not found.")
    get_project(db, user, scan.project_id)
    return scan


def queue_scan(db: Db, user: User, project_id: uuid.UUID, source: str, name: str,
               payload: bytes | None) -> Scan:  # fmt: skip
    check_rate_limit(f"scan:{user.id}", 30, 3600)
    scan = Scan(project_id=project_id, source=source, source_name=name[:200], payload=payload)
    db.add(scan)
    db.commit()
    return scan


@router.post("/projects/{project_id}/scans/snippet", response_model=ScanSummary, status_code=202)
def scan_snippet(project_id: uuid.UUID, body: SnippetIn, user: CurrentUser, db: Db):
    get_project(db, user, project_id)
    return queue_scan(db, user, project_id, "snippet", body.filename, body.code.encode())


@router.post("/projects/{project_id}/scans/zip", response_model=ScanSummary, status_code=202)
def scan_zip(project_id: uuid.UUID, user: CurrentUser, db: Db, file: Annotated[UploadFile, File()]):
    get_project(db, user, project_id)
    limit = get_settings().max_zip_bytes
    data = file.file.read(limit + 1)
    if len(data) > limit:
        raise AppError(f"The zip file must be smaller than {limit // 1024 // 1024} MB.")
    if not data.startswith(b"PK"):
        raise AppError("Upload a .zip file.")
    return queue_scan(db, user, project_id, "zip", file.filename or "upload.zip", data)


@router.post("/projects/{project_id}/scans/github", response_model=ScanSummary, status_code=202)
def scan_github(project_id: uuid.UUID, user: CurrentUser, db: Db):
    project = get_project(db, user, project_id)
    if not project.repo_url:
        raise AppError("Add a GitHub address to the project first.")
    return queue_scan(db, user, project_id, "github", project.repo_url, None)


@router.get("/projects/{project_id}/scans", response_model=Page[ScanSummary])
def list_scans(project_id: uuid.UUID, user: CurrentUser, db: Db, paging: PageParams):
    get_project(db, user, project_id)
    query = select(Scan).where(Scan.project_id == project_id).order_by(Scan.created_at.desc())
    return paginate(db, query, paging)


@router.get("/scans/{scan_id}", response_model=ScanDetail)
def read_scan(scan_id: uuid.UUID, user: CurrentUser, db: Db):
    scan = get_scan(db, user, scan_id)
    summary = ScanSummary.model_validate(scan).model_dump()
    project = scan.project
    return ScanDetail(**summary, project_name=project.name, minimum_score=project.minimum_score)


def describe_finding(finding: Finding, decision: Decision | None) -> FindingOut:
    rule = RULES[finding.rule_id]
    return FindingOut(
        id=finding.id, file_id=finding.file_id, path=finding.file.path, line=finding.line,
        rule_id=rule.id, rule_name=rule.name, category=finding.category,
        severity=finding.severity, message=finding.message, code=finding.code,
        way=finding.way, can_fix=finding.rule_id in FIXES and finding.file.path.endswith(".py"),
        suggestion=rule.suggestion, cwe=rule.cwe, is_new=finding.is_new,
        decision=decision.status if decision else None, note=decision.note if decision else "",
    )  # fmt: skip


def load_decisions(db: Db, scan: Scan) -> dict[str, Decision]:
    rows = db.scalars(select(Decision).where(Decision.project_id == scan.project_id))
    return {row.fingerprint: row for row in rows}


@router.get("/scans/{scan_id}/findings", response_model=Page[FindingOut])
def list_findings(
    scan_id: uuid.UUID,
    user: CurrentUser,
    db: Db,
    paging: PageParams,
    q: Annotated[str | None, Query(max_length=100)] = None,
    severity: str | None = None,
    category: str | None = None,
    file_id: uuid.UUID | None = None,
    show: Literal["open", "new", "decided", "all"] = "open",
):
    scan = get_scan(db, user, scan_id)
    decided = select(Decision.fingerprint).where(Decision.project_id == scan.project_id)
    query = (
        select(Finding)
        .join(SourceFile)
        .options(joinedload(Finding.file))
        .where(Finding.scan_id == scan_id)
        .order_by(SEVERITY_ORDER, SourceFile.path, Finding.line)
    )
    if q:
        pattern = search_pattern(q)
        query = query.where(or_(Finding.message.ilike(pattern), SourceFile.path.ilike(pattern)))
    if severity:
        query = query.where(Finding.severity == severity)
    if category:
        query = query.where(Finding.category == category)
    if file_id:
        query = query.where(Finding.file_id == file_id)
    if show in ("open", "new"):
        query = query.where(Finding.fingerprint.not_in(decided))
    if show == "new":
        query = query.where(Finding.is_new)
    if show == "decided":
        query = query.where(Finding.fingerprint.in_(decided))
    page = paginate(db, query, paging)
    decisions = load_decisions(db, scan)
    page["items"] = [describe_finding(f, decisions.get(f.fingerprint)) for f in page["items"]]
    return page


@router.put("/findings/{finding_id}/decision", response_model=FindingOut)
def decide(finding_id: uuid.UUID, body: DecisionIn, user: CurrentUser, db: Db):
    """Accept a finding, mark it as a false positive, or open it again."""
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise NotFound("Finding not found.")
    scan = get_scan(db, user, finding.scan_id)
    decision = db.get(Decision, (scan.project_id, finding.fingerprint))
    if body.status == "open":
        if decision:
            db.delete(decision)
            decision = None
    else:
        if decision is None:
            decision = Decision(project_id=scan.project_id, fingerprint=finding.fingerprint)
            db.add(decision)
        decision.status, decision.note = body.status, body.note
    db.flush()
    update_score(db, scan)
    db.commit()
    return describe_finding(finding, decision)


@router.get("/scans/{scan_id}/functions", response_model=Page[FunctionOut])
def list_functions(
    scan_id: uuid.UUID,
    user: CurrentUser,
    db: Db,
    paging: PageParams,
    q: Annotated[str | None, Query(max_length=100)] = None,
    level: Literal["high", "medium", "low"] | None = None,
    sort: Literal["risk", "complexity", "size"] = "risk",
):
    get_scan(db, user, scan_id)
    order = {
        "risk": FunctionResult.risk_probability.desc().nulls_last(),
        "complexity": FunctionResult.complexity.desc(),
        "size": FunctionResult.sloc.desc(),
    }[sort]
    query = (
        select(FunctionResult)
        .join(SourceFile)
        .options(joinedload(FunctionResult.file))
        .where(FunctionResult.scan_id == scan_id)
        .order_by(order, FunctionResult.complexity.desc(), FunctionResult.id)
    )
    if q:
        pattern = search_pattern(q)
        query = query.where(or_(FunctionResult.name.ilike(pattern), SourceFile.path.ilike(pattern)))
    if level:
        query = query.where(FunctionResult.risk_level == level)
    page = paginate(db, query, paging)
    for function in page["items"]:
        function.path = function.file.path
    return page


@router.get("/scans/{scan_id}/files", response_model=Page[FileRow])
def list_files(scan_id: uuid.UUID, user: CurrentUser, db: Db, paging: PageParams):
    get_scan(db, user, scan_id)
    query = (
        select(SourceFile)
        .where(SourceFile.scan_id == scan_id)
        .order_by(SourceFile.findings.desc(), SourceFile.path)
    )
    return paginate(db, query, paging)


@router.get("/files/{file_id}")
def read_file(file_id: uuid.UUID, user: CurrentUser, db: Db):
    """The source code of one file with its findings, for the code view."""
    file = db.get(SourceFile, file_id)
    if file is None:
        raise NotFound("File not found.")
    scan = get_scan(db, user, file.scan_id)
    findings = db.scalars(select(Finding).where(Finding.file_id == file_id).order_by(Finding.line))
    decisions = load_decisions(db, scan)
    return {
        "id": file.id,
        "scan_id": file.scan_id,
        "path": file.path,
        "parse_error": file.parse_error,
        "content": file.content,
        "findings": [describe_finding(f, decisions.get(f.fingerprint)) for f in findings],
    }


def all_open_findings(db: Db, user: User, scan_id: uuid.UUID) -> list[FindingOut]:
    scan = get_scan(db, user, scan_id)
    decisions = load_decisions(db, scan)
    query = (
        select(Finding)
        .join(SourceFile)
        .options(joinedload(Finding.file))
        .where(Finding.scan_id == scan_id)
        .order_by(SEVERITY_ORDER, SourceFile.path, Finding.line)
    )
    return [describe_finding(f, None) for f in db.scalars(query) if f.fingerprint not in decisions]


def safe_cell(value: object) -> str:
    """Excel runs cells that start with = + - or @ as formulas. A quote stops that."""
    text = str(value)
    return f"'{text}" if text.startswith(("=", "+", "-", "@")) else text


@router.get("/scans/{scan_id}/report.csv")
def report_csv(scan_id: uuid.UUID, user: CurrentUser, db: Db):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Severity", "Rule", "Name", "File", "Line", "Message", "Code", "Suggestion"])
    for f in all_open_findings(db, user, scan_id):
        row = [f.severity, f.rule_id, f.rule_name, f.path, f.line, f.message, f.code, f.suggestion]
        writer.writerow([safe_cell(value) for value in row])
    return Response(output.getvalue(), media_type="text/csv")


@router.get("/scans/{scan_id}/report.sarif")
def report_sarif(scan_id: uuid.UUID, user: CurrentUser, db: Db):
    findings = [f.model_dump() for f in all_open_findings(db, user, scan_id)]
    return make_sarif(findings)


class FixOut(BaseModel):
    patch: str


@router.get("/findings/{finding_id}/fix", response_model=FixOut)
def read_fix(finding_id: uuid.UUID, user: CurrentUser, db: Db):
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise NotFound("Finding not found.")
    get_scan(db, user, finding.scan_id)
    path, content = finding.file.path, finding.file.content
    fixed = fix_file(path, content, finding.rule_id, finding.line)
    if fixed is None:
        raise NotFound("There is no safe automatic fix for this place.")
    return FixOut(patch=make_patch(path, content, fixed))


@router.get("/scans/{scan_id}/fixes.patch")
def all_fixes(scan_id: uuid.UUID, user: CurrentUser, db: Db):
    """All automatic fixes in one file. Use it with ``git apply codeguard.patch``."""
    scan = get_scan(db, user, scan_id)
    accepted = load_decisions(db, scan)
    findings = db.scalars(select(Finding).where(Finding.scan_id == scan_id))
    by_file: dict[uuid.UUID, list[Finding]] = defaultdict(list)
    for finding in findings:
        by_file[finding.file_id].append(finding)
    patch = ""
    for file in db.scalars(
        select(SourceFile)
        .where(SourceFile.id.in_(by_file), SourceFile.path.endswith(".py"))
        .options(undefer(SourceFile.content))
        .order_by(SourceFile.path)
    ):
        skip = {(f.rule_id, f.line) for f in by_file[file.id] if f.fingerprint in accepted}
        fixed, _ = fix_everything(file.path, file.content, skip)
        patch += make_patch(file.path, file.content, fixed)
    return Response(patch, media_type="text/x-diff")


def read_progress(scan_id: uuid.UUID) -> dict:
    with get_sessionmaker()() as db:
        scan = db.get(Scan, scan_id)
        if scan is None:  # the project was deleted
            return {"status": "failed", "step": "Deleted", "progress": 0}
        return {"status": scan.status, "step": scan.step, "progress": scan.progress}


@router.get("/scans/{scan_id}/events")
def scan_events(scan_id: uuid.UUID, user: CurrentUser, db: Db):
    """Server-sent events: the server sends a line whenever the progress changes."""
    get_scan(db, user, scan_id)

    async def events():
        last = None
        for _ in range(MAX_LIVE_SECONDS * 2):
            now = await run_in_threadpool(read_progress, scan_id)
            if now != last:
                yield f"data: {json.dumps(now)}\n\n"
                last = now
            if now["status"] in ("completed", "failed"):
                return
            await asyncio.sleep(0.5)

    headers = {"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    return StreamingResponse(events(), media_type="text/event-stream", headers=headers)
