import json
import subprocess

import httpx
import pytest

from app.analysis.history import RepoHistory
from app.analysis.rules import RULES
from app.db.models import Finding, Scan
from app.seed import DEMO, zip_folder
from app.services import scanner

BAD = "import pickle\n\ndef load(data):\n    return pickle.loads(data)\n\ndef run():\n    return eval(input())\n"
FIXED = "import json\n\ndef load(data):\n    return json.loads(data)\n\ndef run():\n    return eval(input())\n"


@pytest.fixture
def project(user):
    response = user.post("/projects", json={"name": "Shop", "minimum_score": 60})
    assert response.status_code == 201
    return response.json()


def scan_code(account, db, project, code, filename="app.py"):
    body = {"filename": filename, "code": code}
    response = account.post(f"/projects/{project['id']}/scans/snippet", json=body)
    assert response.status_code == 202, response.text
    assert response.json()["status"] == "queued"
    assert scanner.process_next_scan(db)
    return account.get(f"/scans/{response.json()['id']}").json()


def test_projects(user, admin):
    body = {"name": "Shop", "repo_url": "https://github.com/pallets/click.git"}
    project = user.post("/projects", json=body).json()
    assert project["repo_url"] == "https://github.com/pallets/click"
    assert user.post("/projects", json=body).status_code == 409
    assert user.post("/projects", json={"name": "B", "repo_url": "http://x"}).status_code == 422
    changed = user.put(f"/projects/{project['id']}", json={"name": "New", "minimum_score": 90})
    assert changed.json()["minimum_score"] == 90
    assert user.get("/projects", params={"q": "new"}).json()["total"] == 1
    # other accounts, even admins, cannot see the code of a project
    assert admin.get(f"/projects/{project['id']}").status_code == 404
    assert admin.delete(f"/projects/{project['id']}").status_code == 404
    assert user.delete(f"/projects/{project['id']}").status_code == 204


def test_snippet_scan(user, admin, db, project):
    scan = scan_code(user, db, project, BAD)
    assert scan["status"] == "completed"
    assert (scan["critical"], scan["high"], scan["functions"]) == (1, 0, 2)
    assert scan["passed"] is False and scan["has_history"] is False
    findings = user.get(f"/scans/{scan['id']}/findings").json()["items"]
    assert [f["rule_id"] for f in findings] == ["CG101", "CG105"]
    code = user.get(f"/files/{findings[0]['file_id']}").json()
    assert code["content"] == BAD and len(code["findings"]) == 2
    functions = user.get(f"/scans/{scan['id']}/functions").json()["items"]
    assert all(f["risk_probability"] is None for f in functions)
    # the submitted source is removed from the queue table
    assert db.get(Scan, scan["id"]).payload is None
    for path in (f"/scans/{scan['id']}", f"/scans/{scan['id']}/findings",
                 f"/files/{findings[0]['file_id']}", f"/scans/{scan['id']}/report.csv"):  # fmt: skip
        assert admin.get(path).status_code == 404


def test_live_progress(user, admin, db, project):
    scan = scan_code(user, db, project, BAD)
    answer = user.get(f"/scans/{scan['id']}/events")
    assert answer.headers["content-type"].startswith("text/event-stream")
    now = json.loads(answer.text.removeprefix("data: "))
    assert now == {"status": "completed", "step": "Finished", "progress": 100}
    assert admin.get(f"/scans/{scan['id']}/events").status_code == 404


def test_automatic_fixes(user, admin, db, project, tmp_path):
    code = (
        "import requests\n\ndef load(url, seen=[]):\n    return requests.get(url, verify=False)\n"
    )
    scan = scan_code(user, db, project, code)
    findings = user.get(f"/scans/{scan['id']}/findings").json()["items"]
    assert {f["rule_id"]: f["can_fix"] for f in findings} == dict.fromkeys(
        ["CG107", "CG201", "CG208"], True
    )
    unchecked = next(f for f in findings if f["rule_id"] == "CG107")
    fix = f"/findings/{unchecked['id']}/fix"
    assert "+    return requests.get(url, verify=True)" in user.get(fix).json()["patch"]
    assert admin.get(fix).status_code == 404

    # Git accepts the patch with all fixes
    accepted = next(f for f in findings if f["rule_id"] == "CG208")
    user.put(f"/findings/{accepted['id']}/decision", json={"status": "accepted"})
    (tmp_path / "app.py").write_text(code)
    patch = user.get(f"/scans/{scan['id']}/fixes.patch").text
    subprocess.run(["git", "apply"], input=patch.encode(), cwd=tmp_path, check=True)
    fixed = (tmp_path / "app.py").read_text()
    assert "seen=None" in fixed and "verify=True" in fixed
    assert "timeout" not in fixed  # this finding was accepted


def test_javascript_and_requirements(user, db, project):
    script = "export const show = (box, name) => { box.innerHTML = `<b>${name}</b>` }"
    scan = scan_code(user, db, project, script, "web/show.tsx")
    assert scan["functions"] == 1 and scan["high"] == 1
    scan = scan_code(user, db, project, "flask==2.0.1\n", "requirements.txt")
    finding = user.get(f"/scans/{scan['id']}/findings").json()["items"][0]
    assert finding["rule_id"] == "CG401" and "CVE-2023-30861" in finding["message"]


def test_new_and_fixed_findings(user, db, project):
    first = scan_code(user, db, project, BAD)
    assert (first["new_findings"], first["fixed_findings"]) == (0, 0)
    second = scan_code(user, db, project, FIXED + "\n\ndef more(y):\n    exec(y)\n")
    assert (second["new_findings"], second["fixed_findings"]) == (1, 1)
    new = user.get(f"/scans/{second['id']}/findings", params={"show": "new"}).json()["items"]
    assert [f["line"] for f in new] == [11]


def test_decision_changes_score_and_is_remembered(user, db, project):
    scan = scan_code(user, db, project, FIXED)
    finding = user.get(f"/scans/{scan['id']}/findings").json()["items"][0]
    body = {"status": "accepted", "note": "Only trusted input"}
    assert user.put(f"/findings/{finding['id']}/decision", json=body).status_code == 200
    after = user.get(f"/scans/{scan['id']}").json()
    assert after["critical"] == 0 and after["score"] > scan["score"] and after["passed"]
    # still accepted in the next scan
    again = scan_code(user, db, project, "# changed\n" + FIXED)
    assert again["critical"] == 0
    user.put(f"/findings/{finding['id']}/decision", json={"status": "open"})
    assert user.get(f"/scans/{scan['id']}").json()["critical"] == 1


def test_zip_scan_and_reports(user, db, project):
    path = f"/projects/{project['id']}/scans/zip"
    bad = user.post(path, files={"file": ("a.zip", b"hello")})
    assert bad.status_code == 400
    data = zip_folder(DEMO / "v1")
    scan_id = user.post(path, files={"file": ("shop.zip", data)}).json()["id"]
    scanner.process_next_scan(db)
    scan = user.get(f"/scans/{scan_id}").json()
    assert scan["files"] == 5 and scan["critical"] == 1
    table = user.get(f"/scans/{scan_id}/report.csv").text
    assert "SQL built from strings" in table
    sarif = user.get(f"/scans/{scan_id}/report.sarif").json()
    assert sarif["version"] == "2.1.0"
    total = scan["critical"] + scan["high"] + scan["medium"] + scan["low"]
    assert len(sarif["runs"][0]["results"]) == total
    files = user.get(f"/scans/{scan_id}/files").json()
    assert files["total"] == 5
    dashboard = user.get("/dashboard").json()
    assert dashboard["scanned_projects"] == 1 and dashboard["top_rules"]


def test_damaged_zip_fails_with_a_message(user, db, project):
    path = f"/projects/{project['id']}/scans/zip"
    scan_id = user.post(path, files={"file": ("a.zip", b"PK broken")}).json()["id"]
    scanner.process_next_scan(db)
    scan = user.get(f"/scans/{scan_id}").json()
    assert scan["status"] == "failed" and "damaged" in scan["error"]


@pytest.fixture
def github_project(user):
    body = {"name": "Click", "repo_url": "https://github.com/pallets/click"}
    return user.post("/projects", json=body).json()


def test_github_scan_uses_the_model(user, db, github_project, monkeypatch):
    code = {"src/a.py": BAD, "tests/test_a.py": BAD}
    history = RepoHistory()
    monkeypatch.setattr(scanner, "download_github", lambda owner, name: code)
    monkeypatch.setattr(scanner, "load_github_history", lambda owner, name: history)
    scan_id = user.post(f"/projects/{github_project['id']}/scans/github").json()["id"]
    scanner.process_next_scan(db)
    assert user.get(f"/scans/{scan_id}").json()["has_history"] is True
    functions = user.get(f"/scans/{scan_id}/functions").json()["items"]
    # only production code gets a prediction, and it comes with reasons
    assert {f["path"]: f["risk_level"] is not None for f in functions} == {
        "src/a.py": True,
        "tests/test_a.py": False,
    }
    assert functions[0]["reasons"]


def test_network_errors_are_tried_again(user, db, github_project, monkeypatch):
    def offline(owner, name):
        raise httpx.ConnectError("offline")

    monkeypatch.setattr(scanner, "download_github", offline)
    scan_id = user.post(f"/projects/{github_project['id']}/scans/github").json()["id"]
    statuses = []
    for _ in range(3):
        scanner.process_next_scan(db)
        statuses.append(user.get(f"/scans/{scan_id}").json()["status"])
    assert statuses == ["queued", "queued", "failed"]


def test_queue_gives_a_scan_to_one_worker_only(user, db, project):
    from sqlalchemy import select

    from app.db.session import get_sessionmaker

    body = {"code": BAD}
    user.post(f"/projects/{project['id']}/scans/snippet", json=body)
    locked = db.scalar(select(Scan).with_for_update())
    assert locked is not None
    with get_sessionmaker()() as other:
        assert scanner.claim_next_scan(other) is None
    db.rollback()
    assert scanner.claim_next_scan(db) is not None


def test_other_pages(user, admin):
    assert len(user.get("/rules").json()) == len(RULES)
    assert "test" in user.get("/model-card").json()
    assert 0.8 < user.get("/benchmark").json()["test"]["found"] < 1
    assert user.get("/dashboard").json()["average_score"] is None
    assert user.get("/admin/overview").status_code == 403
    assert admin.get("/admin/overview").json()["projects"] == 0


def test_findings_are_deleted_with_the_project(user, db, project):
    scan_code(user, db, project, BAD)
    user.delete(f"/projects/{project['id']}")
    assert db.query(Finding).count() == 0
