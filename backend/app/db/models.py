import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    LargeBinary,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

ROLES = ("user", "admin")
SCAN_STATUSES = ("queued", "running", "completed", "failed")
SOURCES = ("snippet", "zip", "github")
SEVERITIES = ("critical", "high", "medium", "low")


class Base(DeclarativeBase):
    metadata = MetaData(
        naming_convention={
            "ix": "ix_%(column_0_label)s",
            "uq": "uq_%(table_name)s_%(column_0_name)s",
            "ck": "ck_%(table_name)s_%(constraint_name)s",
            "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
            "pk": "pk_%(table_name)s",
        }
    )
    type_annotation_map = {datetime: DateTime(timezone=True)}


def uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(primary_key=True, default=uuid.uuid4)


def created() -> Mapped[datetime]:
    return mapped_column(server_default=func.now())


def fk(target: str, *, ondelete: str = "CASCADE", **kwargs) -> Mapped:
    return mapped_column(ForeignKey(target, ondelete=ondelete), **kwargs)


def one_of(column: str, values: tuple[str, ...]) -> CheckConstraint:
    allowed = ", ".join(f"'{v}'" for v in values)
    return CheckConstraint(f"{column} IN ({allowed})", name=column)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        one_of("role", ROLES),
        one_of("theme", ("system", "light", "dark")),
        CheckConstraint("email = lower(email)", name="email_lowercase"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    email: Mapped[str] = mapped_column(String(254), unique=True)
    full_name: Mapped[str] = mapped_column(String(100))
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default=ROLES[0])
    is_active: Mapped[bool] = mapped_column(default=True)
    theme: Mapped[str] = mapped_column(String(10), default="system")
    notifications_enabled: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = created()
    last_login_at: Mapped[datetime | None]


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = fk("users.id", index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    expires_at: Mapped[datetime]
    revoked_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = created()

    user: Mapped[User] = relationship()


class Notification(Base):
    __tablename__ = "notifications"
    __table_args__ = (Index("ix_notifications_user_created", "user_id", text("created_at DESC")),)

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = fk("users.id")
    title: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(String(500))
    link: Mapped[str | None] = mapped_column(String(300))
    read_at: Mapped[datetime | None]
    created_at: Mapped[datetime] = created()


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_logs_created", text("created_at DESC")),)

    id: Mapped[int] = mapped_column(primary_key=True)
    actor_id: Mapped[uuid.UUID | None] = fk("users.id", ondelete="SET NULL")
    action: Mapped[str] = mapped_column(String(50))
    target: Mapped[str] = mapped_column(String(200))
    detail: Mapped[dict] = mapped_column(JSONB, default=dict)
    created_at: Mapped[datetime] = created()

    actor: Mapped[User | None] = relationship()


class Project(Base):
    __tablename__ = "projects"
    __table_args__ = (
        UniqueConstraint("owner_id", "name"),
        CheckConstraint("minimum_score BETWEEN 0 AND 100", name="minimum_score"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    owner_id: Mapped[uuid.UUID] = fk("users.id")
    name: Mapped[str] = mapped_column(String(80))
    description: Mapped[str] = mapped_column(String(300), default="")
    repo_url: Mapped[str | None] = mapped_column(String(200))
    # Quality gate: a scan passes with this score and no open critical finding.
    minimum_score: Mapped[int] = mapped_column(default=70)
    created_at: Mapped[datetime] = created()


class Scan(Base):
    """One analysis of a project. The table is also the queue for the background worker."""

    __tablename__ = "scans"
    __table_args__ = (
        one_of("status", SCAN_STATUSES),
        one_of("source", SOURCES),
        Index("ix_scans_project_created", "project_id", text("created_at DESC")),
        Index("ix_scans_status_created", "status", "created_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    project_id: Mapped[uuid.UUID] = fk("projects.id")
    status: Mapped[str] = mapped_column(String(10), default="queued")
    source: Mapped[str] = mapped_column(String(10))
    source_name: Mapped[str] = mapped_column(String(200))
    # The submitted code. It is deleted as soon as the scan is finished.
    payload: Mapped[bytes | None] = mapped_column(LargeBinary, deferred=True)
    error: Mapped[str | None] = mapped_column(String(300))
    attempts: Mapped[int] = mapped_column(default=0)
    step: Mapped[str] = mapped_column(String(60), default="Waiting")
    progress: Mapped[int] = mapped_column(default=0)  # percent
    created_at: Mapped[datetime] = created()
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]

    score: Mapped[float | None]
    passed: Mapped[bool | None]
    has_history: Mapped[bool] = mapped_column(default=False)
    files: Mapped[int] = mapped_column(default=0)
    lines: Mapped[int] = mapped_column(default=0)
    functions: Mapped[int] = mapped_column(default=0)
    critical: Mapped[int] = mapped_column(default=0)
    high: Mapped[int] = mapped_column(default=0)
    medium: Mapped[int] = mapped_column(default=0)
    low: Mapped[int] = mapped_column(default=0)
    new_findings: Mapped[int] = mapped_column(default=0)
    fixed_findings: Mapped[int] = mapped_column(default=0)
    high_risk_functions: Mapped[int] = mapped_column(default=0)

    project: Mapped[Project] = relationship()


class SourceFile(Base):
    __tablename__ = "source_files"
    __table_args__ = (UniqueConstraint("scan_id", "path"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    scan_id: Mapped[uuid.UUID] = fk("scans.id")
    path: Mapped[str] = mapped_column(String(400))
    lines: Mapped[int]
    findings: Mapped[int] = mapped_column(default=0)
    parse_error: Mapped[str | None] = mapped_column(String(300))
    content: Mapped[str] = mapped_column(Text, deferred=True)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        one_of("severity", SEVERITIES),
        UniqueConstraint("scan_id", "fingerprint"),
        Index("ix_findings_scan_severity", "scan_id", "severity"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    scan_id: Mapped[uuid.UUID] = fk("scans.id")
    file_id: Mapped[uuid.UUID] = fk("source_files.id", index=True)
    rule_id: Mapped[str] = mapped_column(String(10))
    category: Mapped[str] = mapped_column(String(16))
    severity: Mapped[str] = mapped_column(String(8))
    line: Mapped[int]
    message: Mapped[str] = mapped_column(String(400))
    code: Mapped[str] = mapped_column(String(200))
    # How input of the user gets there: [[line, what happens], ...]. Empty when we do not know.
    way: Mapped[list] = mapped_column(JSONB, default=list)
    # Identifies the same problem in different scans (see services/scanner.py).
    fingerprint: Mapped[str] = mapped_column(String(40))
    is_new: Mapped[bool]

    file: Mapped[SourceFile] = relationship()


class Decision(Base):
    """A reviewer said "this is fine". Saved per project, so it also counts for later scans."""

    __tablename__ = "decisions"
    __table_args__ = (one_of("status", ("accepted", "false_positive")),)

    project_id: Mapped[uuid.UUID] = fk("projects.id", primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(40), primary_key=True)
    status: Mapped[str] = mapped_column(String(16))
    note: Mapped[str] = mapped_column(String(300), default="")
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now(), onupdate=func.now())


class FunctionResult(Base):
    __tablename__ = "function_results"
    __table_args__ = (Index("ix_function_results_scan_risk", "scan_id", "risk_percentile"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    scan_id: Mapped[uuid.UUID] = fk("scans.id")
    file_id: Mapped[uuid.UUID] = fk("source_files.id", index=True)
    name: Mapped[str] = mapped_column(String(300))
    start_line: Mapped[int]
    end_line: Mapped[int]
    complexity: Mapped[int]
    sloc: Mapped[int]
    max_nesting: Mapped[int]
    # Empty when there is no Git history, or for tests and docs.
    risk_probability: Mapped[float | None]
    risk_percentile: Mapped[float | None]
    risk_level: Mapped[str | None] = mapped_column(String(6))
    reasons: Mapped[list | None] = mapped_column(JSONB)

    file: Mapped[SourceFile] = relationship()
