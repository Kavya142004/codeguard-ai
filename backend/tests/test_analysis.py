import asyncio
import io
import json
import subprocess
import zipfile
from datetime import UTC, datetime

import numpy as np
import pytest
from mcp import Client
from packaging.version import Version

from app import check
from app.analysis.dependencies import check_dependencies, is_affected
from app.analysis.files import fix_everything
from app.analysis.history import read_history
from app.mcp_server import server
from app.ml.predictor import explain_scores, load_model, load_model_card, predict_risks
from app.services.scanner import analyze_file, quality_score
from app.services.sources import SourceError, parse_github_url, read_zip


def rules_in(code: str) -> set[str]:
    return {finding.rule.id for finding, _, _ in analyze_file("app.py", code)["findings"]}


@pytest.mark.parametrize(
    ("rule", "bad", "good"),
    [
        ("CG101", "eval(text)", "import ast\nast.literal_eval(text)"),
        ("CG102", "import os\nos.system('rm ' + name)", "import os\nos.system('ls')"),
        (
            "CG103",
            "db.execute(f'SELECT * FROM users WHERE id = {x}')",
            "db.execute('SELECT * FROM users WHERE id = ?', (x,))",
        ),
        (
            "CG103",
            "def f(db, x):\n    q = f'SELECT * FROM t WHERE id = {x}'\n    db.execute(q)",
            "def f(db, x):\n    q = 'SELECT * FROM t WHERE id = ?'\n    db.execute(q, (x,))",
        ),
        ("CG104", "password = 'Sup3r-S3cret-99'", "import os\npassword = os.environ['PASSWORD']"),
        ("CG105", "import pickle\npickle.loads(data)", "import json\njson.loads(data)"),
        (
            "CG107",
            "import requests\nrequests.get(u, verify=False)",
            "import requests\nrequests.get(u)",
        ),
        ("CG201", "def f(a=[]):\n    return a", "def f(a=None):\n    return a"),
    ],
)
def test_rule_finds_bad_code_but_not_good_code(rule, bad, good):
    assert rule in rules_in(bad)
    assert rule not in rules_in(good)


def test_ignore_comment():
    assert "CG101" not in rules_in("eval(text)  # codeguard: ignore[CG101]")
    assert "CG101" in rules_in("eval(text)  # codeguard: ignore[CG102]")


def test_syntax_error_is_reported():
    assert analyze_file("a.py", "def broken(:")["error"].startswith("Line 1")


def test_fingerprint_does_not_depend_on_line_number():
    first = analyze_file("a.py", "eval(x)")["findings"]
    moved = analyze_file("a.py", "# comment\n\neval(x)")["findings"]
    twice = analyze_file("a.py", "eval(x)\neval(x)")["findings"]
    assert first[0][2] == moved[0][2]
    assert len({fingerprint for _, _, fingerprint in twice}) == 2


def test_score():
    assert quality_score({}, 1000) == 100
    assert quality_score({"critical": 1}, 1000) < quality_score({"low": 1}, 1000)
    # the same density gives the same score
    assert quality_score({"high": 10}, 10_000) == quality_score({"high": 1}, 1000)


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/pallets/click", ("pallets", "click")),
        ("https://github.com/pallets/click.git", ("pallets", "click")),
        ("http://github.com/pallets/click", None),
        ("https://github.com.evil.com/a/b", None),
        ("https://github.com@localhost/a/b", None),
        ("https://github.com/a/..", None),
        ("file:///etc/passwd", None),
    ],
)
def test_github_url(url, expected):
    assert parse_github_url(url) == expected


def make_zip(files: dict[str, str | bytes]) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return data.getvalue()


def test_zip_paths_are_cleaned():
    files = read_zip(make_zip({"../../etc/a.py": "x = 1", "b.txt": "no", ".venv/c.py": "x"}))
    assert files == {"etc/a.py": "x = 1"}


def test_zip_bomb_is_rejected(monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "max_source_bytes", 1000)
    with pytest.raises(SourceError, match="too large"):
        read_zip(make_zip({"a.py": b" " * 1_000_000}))


def test_damaged_zip():
    with pytest.raises(SourceError):
        read_zip(b"PK not a zip")


def flows(code: str) -> dict[str, list[int]]:
    """Rule -> the lines on the way of the input."""
    findings = analyze_file("app.py", "from flask import request\n" + code)["findings"]
    return {f.rule.id: [line for line, _ in f.way] for f, _, _ in findings if f.way}


def test_input_is_followed_across_functions():
    code = """
def find(db, name):
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    return db.execute(query)

def page(db):
    return {"users": find(db, request.args["name"])}
"""
    assert flows(code) == {"CG103": [8, 4, 5]}


@pytest.mark.parametrize(
    "line",
    [
        "number = int(request.args['n'])",
        "number = secure_filename(request.args['n'])",
        "number = request.args['n']\nif not number.isalnum():\n    raise ValueError",
        "number = 'a' if 1 + 1 == 2 else request.args['n']",
        "MODE = 'safe'\nnumber = request.args['n']\nif MODE == 'safe':\n    number = 'a'",
    ],
)
def test_no_false_alarm_when_input_is_checked_or_never_used(line):
    start = "from werkzeug.utils import secure_filename\n"
    assert flows(f"{start}{line}\nopen(number)") == {}
    assert "CG111" in flows("number = request.args['n']\nopen(number)")


def test_severity_depends_on_what_we_know():
    known = analyze_file("a.py", "eval(input())")["findings"][0][0]
    unknown = analyze_file("a.py", "def f(x):\n    eval(x)")["findings"][0][0]
    assert (known.severity, unknown.severity) == ("critical", "high")


@pytest.mark.parametrize(
    ("rule", "bad", "good"),
    [
        ("CG101", "eval(text)", "JSON.parse(text)"),
        ("CG102", "exec(`rm ${name}`)", "execFile('rm', [name])"),
        ("CG103", "db.query(`SELECT * FROM t WHERE a = ${a}`)", "db.query('SELECT 1', [a])"),
        ("CG104", "const password = 'Sup3r-S3cret-99'", "const password = process.env.PASSWORD"),
        ("CG110", "const token = Math.random()", "const token = crypto.randomUUID()"),
        ("CG113", "box.innerHTML = name", "box.textContent = name"),
        ("CG203", "try { run() } catch (e) {}", "try { run() } catch (e) { log(e) }"),
        ("CG212", "if (a == 1) run()", "if (a === 1 || b == null) run()"),
    ],
)
def test_javascript_rules(rule, bad, good):
    def found(code):
        return {f.rule.id for f, _, _ in analyze_file("a.js", code)["findings"]}

    assert rule in found(bad)
    assert rule not in found(good)


def test_javascript_functions():
    code = "const pay = async (a, b) => {\n  if (a && b) {\n    for (const x of a) go(x)\n  }\n}\n"
    function = analyze_file("pay.ts", code)["functions"][0]
    assert (function.qualname, function.start_line, function.end_line) == ("pay", 1, 5)
    assert function.features["cyclomatic"] == 4 and function.features["max_nesting"] == 2


def test_dependencies():
    def problems(text):
        return [f.symbol for f in check_dependencies("requirements.txt", text)]

    assert problems("Django==4.2.1\nflask>=1.0  # not a fixed version\n-r other.txt") == ["django"]
    assert problems("lxml==4.6.2\n") == ["lxml"]
    assert is_affected(Version("1.5"), {"versions": [], "ranges": [["1.0", "1.6", None]]})
    assert not is_affected(Version("1.6"), {"versions": [], "ranges": [["1.0", "1.6", None]]})
    assert is_affected(Version("1.6"), {"versions": [], "ranges": [["1.0", None, "1.6"]]})


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("x = yaml.load(text)", "x = yaml.safe_load(text)"),
        ("requests.get(url)", "requests.get(url, timeout=10)"),
        ("if ä == None: pass", "if ä is None: pass"),
        ("r.set_cookie('a', b, secure=False)", "r.set_cookie('a', b, secure=True, httponly=True)"),
        ("assert (x, 'text')", "assert x, 'text'"),
    ],
)
def test_fixes(before, after):
    start = "import requests, yaml\n"
    assert fix_everything("a.py", start + before) == (start + after, 1)


def test_no_fix_without_a_safe_solution():
    code = "eval(text)\n"
    assert fix_everything("a.py", code) == (code, 0)


def test_command_line(tmp_path, monkeypatch, capsys):
    (tmp_path / "a.py").write_text("import yaml\nyaml.load(input())\n")
    report = tmp_path / "result.sarif"
    arguments = ["check", str(tmp_path), "--sarif", str(report)]
    monkeypatch.setattr("sys.argv", arguments)
    assert check.main() == 1
    assert "a.py:2  high" in capsys.readouterr().out
    result = json.loads(report.read_text())["runs"][0]["results"][0]
    assert result["ruleId"] == "CG105" and result["codeFlows"]
    monkeypatch.setattr("sys.argv", [*arguments, "--fix"])
    assert check.main() == 0
    assert "safe_load" in (tmp_path / "a.py").read_text()


def test_mcp_server():
    """Talks to the server the way an AI assistant does."""

    async def run():
        async with Client(server) as client:
            names = {tool.name for tool in (await client.list_tools()).tools}
            code = {"filename": "a.py", "code": "def f(a=[]):\n    return a\n"}
            found = await client.call_tool("check_code", code)
            fixed = await client.call_tool("fix_code", code)
            return names, found.structured_content, fixed.structured_content

    names, found, fixed = asyncio.run(run())
    assert names == {"check_code", "fix_code", "explain_rule"}
    assert found["findings"][0]["rule"] == "CG201"
    assert fixed["repaired"] == 1 and "a=None" in fixed["code"]


def test_git_history(tmp_path):
    def git(*args):
        names = ["-c", "user.name=Test", "-c", "user.email=test@example.com"]
        subprocess.run(["git", "-C", tmp_path, *names, *args], check=True, capture_output=True)

    git("init", "-q")
    for number, message in enumerate(("Add feature", "Fix crash", "Fix bug again")):
        first = "def first():\n    a = 1\n    b = 2\n    c = 3\n    return 0\n\n\n"
        (tmp_path / "a.py").write_text(f"{first}def second():\n    a = 1\n    return {number}\n")
        git("add", ".")
        git("commit", "-q", "-m", message)
    history = read_history(tmp_path, datetime.now(UTC))
    assert history.n_commits == 3
    second = history.features("a.py", "second")
    assert (second["h_commits"], second["h_fixes"]) == (3, 2)
    assert (second["f_commits"], second["f_fixes"]) == (3, 2)
    assert history.features("a.py", "first")["f_commits"] == 1
    assert history.features("other.py", "x")["h_commits"] == 0


def test_model_explains_its_predictions():
    names = load_model()["features"]
    calm, busy = dict.fromkeys(names, 0.0), dict.fromkeys(names, 3.0)
    for risk in predict_risks([calm, busy]):
        assert 0 <= risk["probability"] <= 1
        assert 0 <= risk["percentile"] <= 100
        assert risk["level"] in ("low", "medium", "high")
        assert len(risk["reasons"]) == 6
    assert predict_risks([]) == []


def test_reasons_add_up_to_the_prediction():
    saved = load_model()
    values = np.random.default_rng(0).uniform(0, 20, (5, len(saved["features"])))
    parts = explain_scores(saved["regression"], saved["trees"], values).sum(axis=1)
    linear = saved["regression"].decision_function(np.log1p(values))
    trees = saved["trees"].predict(values, raw_score=True)
    assert parts == pytest.approx((linear + trees) / 2)


def test_model_card_has_test_results():
    assert load_model_card()["test"]
