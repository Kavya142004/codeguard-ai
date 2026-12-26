import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Query
from pydantic import AfterValidator, BaseModel, Field, StringConstraints
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError

from app.analysis.rules import RULES
from app.api.deps import AdminUser, CurrentUser, Db, PageParams, paginate, search_pattern
from app.api.schemas import ApiModel, Page
from app.core.errors import Conflict, NotFound
from app.db.models import SEVERITIES, Finding, FunctionResult, Project, Scan, SourceFile, User
from app.ml.predictor import load_model_card
from app.services.audit import add_audit_log
from app.services.sources import parse_github_url

router = APIRouter(tags=["Projects"])
BENCHMARK = Path(__file__).parents[1] / "analysis" / "data" / "benchmark.json"


def check_repo_url(url: str | None) -> str | None:
    if not url:
        return None
    parts = parse_github_url(url)
    if parts is None:
        raise ValueError("Use a public address like https://github.com/owner/name")
    return f"https://github.com/{parts[0]}/{parts[1]}"


Trimmed = StringConstraints(strip_whitespace=True, min_length=2, max_length=80)


class ProjectIn(BaseModel):
    name: Annotated[str, Trimmed]
    description: Annotated[str, Field(max_length=300)] = ""
    repo_url: Annotated[str | None, AfterValidator(check_repo_url)] = None
    minimum_score: Annotated[int, Field(ge=0, le=100)] = 70


class ScanSummary(ApiModel):
    id: uuid.UUID
    project_id: uuid.UUID
    status: str
    step: str
    progress: int
    source: str
    source_name: str
    error: str | None
    created_at: datetime
    finished_at: datetime | None
    score: float | None
    passed: bool | None
    has_history: bool
    files: int
    lines: int
    functions: int
    critical: int
    high: int
    medium: int
    low: int
    new_findings: int
    fixed_findings: int
    high_risk_functions: int


class ProjectOut(ApiModel):
    id: uuid.UUID
    name: str
    description: str
    repo_url: str | None
    minimum_score: int
    created_at: datetime
    latest_scan: ScanSummary | None = None


def get_project(db: Db, user: User, project_id: uuid.UUID) -> Project:
    """Projects of other users answer 404, so nobody can find out which ids exist."""
    project = db.get(Project, project_id)
    if project is None or project.owner_id != user.id:
        raise NotFound("Project not found.")
    return project


def save(db: Db) -> None:
    try:
        db.commit()
    except IntegrityError as error:
        db.rollback()
        raise Conflict("You already have a project with this name.") from error


def with_latest_scans(db: Db, projects: list[Project]) -> list[ProjectOut]:
    # DISTINCT ON gets the newest scan of every project with one query.
    scans = db.scalars(
        select(Scan)
        .where(Scan.project_id.in_([p.id for p in projects]))
        .distinct(Scan.project_id)
        .order_by(Scan.project_id, Scan.created_at.desc())
    )
    latest = {scan.project_id: ScanSummary.model_validate(scan) for scan in scans}
    result = [ProjectOut.model_validate(p) for p in projects]
    for project in result:
        project.latest_scan = latest.get(project.id)
    return result


@router.get("/projects", response_model=Page[ProjectOut])
def list_projects(
    user: CurrentUser,
    db: Db,
    paging: PageParams,
    q: Annotated[str | None, Query(max_length=80)] = None,
):
    query = select(Project).where(Project.owner_id == user.id).order_by(Project.created_at.desc())
    if q:
        pattern = search_pattern(q)
        query = query.where(or_(Project.name.ilike(pattern), Project.description.ilike(pattern)))
    page = paginate(db, query, paging)
    page["items"] = with_latest_scans(db, page["items"])
    return page


@router.post("/projects", response_model=ProjectOut, status_code=201)
def create_project(body: ProjectIn, user: CurrentUser, db: Db):
    project = Project(owner_id=user.id, **body.model_dump())
    db.add(project)
    add_audit_log(db, user, "project.created", body.name)
    save(db)
    return project


@router.get("/projects/{project_id}", response_model=ProjectOut)
def read_project(project_id: uuid.UUID, user: CurrentUser, db: Db):
    return with_latest_scans(db, [get_project(db, user, project_id)])[0]


@router.put("/projects/{project_id}", response_model=ProjectOut)
def update_project(project_id: uuid.UUID, body: ProjectIn, user: CurrentUser, db: Db):
    project = get_project(db, user, project_id)
    for field, value in body.model_dump().items():
        setattr(project, field, value)
    save(db)
    return with_latest_scans(db, [project])[0]


@router.delete("/projects/{project_id}", status_code=204)
def delete_project(project_id: uuid.UUID, user: CurrentUser, db: Db) -> None:
    project = get_project(db, user, project_id)
    db.delete(project)
    add_audit_log(db, user, "project.deleted", project.name)
    db.commit()


@router.get("/dashboard")
def dashboard(user: CurrentUser, db: Db):
    """Numbers from the latest finished scan of each of my projects."""
    projects = {p.id: p for p in db.scalars(select(Project).where(Project.owner_id == user.id))}
    finished = select(Scan).where(Scan.project_id.in_(projects), Scan.status == "completed")
    latest = db.scalars(
        finished.distinct(Scan.project_id).order_by(Scan.project_id, Scan.created_at.desc())
    ).all()
    ids = [scan.id for scan in latest]
    top_rules = db.execute(
        select(Finding.rule_id, func.count())
        .where(Finding.scan_id.in_(ids))
        .group_by(Finding.rule_id)
        .order_by(func.count().desc())
        .limit(6)
    ).all()
    risky = db.execute(
        select(FunctionResult, SourceFile.path)
        .join(SourceFile)
        .where(FunctionResult.scan_id.in_(ids), FunctionResult.risk_level == "high")
        .order_by(FunctionResult.risk_percentile.desc(), FunctionResult.risk_probability.desc())
        .limit(6)
    ).all()
    names = {scan.id: projects[scan.project_id].name for scan in latest}
    since = datetime.now(UTC) - timedelta(days=30)
    recent = db.scalars(
        select(Scan)
        .where(Scan.project_id.in_(projects), Scan.created_at >= since)
        .order_by(Scan.created_at.desc())
        .limit(8)
    )
    return {
        "projects": len(projects),
        "passing": sum(bool(scan.passed) for scan in latest),
        "scanned_projects": len(latest),
        "lines": sum(scan.lines for scan in latest),
        "average_score": round(sum(s.score for s in latest) / len(latest), 1) if latest else None,
        "severity": {name: sum(getattr(s, name) for s in latest) for name in SEVERITIES},
        "top_rules": [{"name": RULES[r].name, "count": c} for r, c in top_rules if r in RULES],
        "risky_functions": [
            {
                "scan_id": f.scan_id,
                "project": names[f.scan_id],
                "name": f.name,
                "path": path,
                "percentile": f.risk_percentile,
            }
            for f, path in risky
        ],
        "recent_scans": [
            ScanSummary.model_validate(s).model_dump() | {"project": projects[s.project_id].name}
            for s in recent
        ],
    }


@router.get("/rules")
def list_rules(_: CurrentUser):
    return list(RULES.values())


@router.get("/model-card")
def model_card(_: CurrentUser):
    return load_model_card()


@router.get("/benchmark")
def benchmark(_: CurrentUser):
    """Result of the security rules, made by tools/owasp_benchmark.py."""
    return json.loads(BENCHMARK.read_text())


@router.get("/admin/overview")
def admin_overview(_: AdminUser, db: Db):
    since = datetime.now(UTC) - timedelta(days=30)
    statuses = dict(db.execute(select(Scan.status, func.count()).group_by(Scan.status)).all())
    seconds = func.extract("epoch", Scan.finished_at - Scan.started_at)
    return {
        "users": db.scalar(select(func.count()).select_from(User)),
        "projects": db.scalar(select(func.count()).select_from(Project)),
        "scans_last_30_days": db.scalar(
            select(func.count()).select_from(Scan).where(Scan.created_at >= since)
        ),
        "scan_status": statuses,
        "average_seconds": round(float(db.scalar(select(func.avg(seconds))) or 0), 1),
    }
