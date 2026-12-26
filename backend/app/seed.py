"""Demo data. The scans are real: the worker analyses the files in app/demo and
one public GitHub repository."""

import io
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.db.models import Project, Scan, User
from app.services.scanner import run_scan

DEMO = Path(__file__).parent / "demo"


def zip_folder(folder: Path) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(folder.rglob("*")):
            archive.write(path, f"shop/{path.relative_to(folder)}")
    return data.getvalue()


def run(db: Session, password: str) -> list[str]:
    password_hash = hash_password(password)
    developer = User(email="dev@example.com", full_name="Asha Developer", role="user")
    admin = User(email="admin@example.com", full_name="Ravi Admin", role="admin")
    for user in (developer, admin):
        user.password_hash = password_hash
        db.add(user)
    db.flush()

    shop = Project(
        owner_id=developer.id,
        name="Online shop",
        description="Small example shop with typical security mistakes.",
    )
    anyio = Project(
        owner_id=developer.id,
        name="AnyIO",
        description="Open source async library, imported from GitHub.",
        repo_url="https://github.com/agronholm/anyio",
    )
    db.add_all([shop, anyio])
    db.flush()

    # Two versions of the shop, so the comparison between scans has something to show.
    for version, days_ago in (("v1", 6), ("v2", 1)):
        time = datetime.now(UTC) - timedelta(days=days_ago)
        scan = Scan(
            project_id=shop.id,
            source="zip",
            source_name=f"shop-{version}.zip",
            payload=zip_folder(DEMO / version),
            created_at=time,
            status="running",
            started_at=datetime.now(UTC),
        )
        db.add(scan)
        db.flush()
        run_scan(db, scan)
        scan.started_at, scan.finished_at = time, time + timedelta(seconds=1)

    # This one is done by the background worker, because it needs the network.
    db.add(Scan(project_id=anyio.id, source="github", source_name=anyio.repo_url))
    db.commit()
    return [developer.email, admin.email]
