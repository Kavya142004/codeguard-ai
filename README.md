# CodeGuard AI: Code Review and Bug Risk Prediction

CodeGuard reads Python, JavaScript and TypeScript code. It follows the input of a user through the
program until it reaches a dangerous call, explains the problem, and repairs many findings itself.
For GitHub projects a model also predicts which functions should be reviewed first. It works as a
website, on the command line, in GitHub pull requests and as a tool for AI assistants (MCP).

![Dashboard](docs/screenshots/dashboard.png)

| Scan result | The way of the input | Automatic fix |
| --- | --- | --- |
| ![Scan](docs/screenshots/scan.png) | ![Code](docs/screenshots/code.png) | ![Fix](docs/screenshots/fix.png) |
| **Why a function is risky** | **How good is it?** | **Use it elsewhere** |
| ![Risk](docs/screenshots/risk.png) | ![Model](docs/screenshots/model.png) | ![Connect](docs/screenshots/connect.png) |

## Features

- **Three ways to scan:** paste code, upload a zip file, or read a public GitHub repository.
- **37 rules** for security, reliability and maintainability. They work on the syntax tree, so words
  in comments never match. Python is read with `ast`, JavaScript and TypeScript with tree-sitter.
- **Data flow analysis:** shows line by line how input of a user gets to SQL, a shell, a file, HTML and
  more, also through several functions. A finding with a proven way counts more than a suspicion.
- **Automatic fixes** for 11 rules. The repaired file is checked again before the fix is offered. All
  fixes together can be downloaded as one patch for `git apply`.
- **Known vulnerabilities** in `requirements.txt` and `pyproject.toml`, with the version that is safe.
  7,665 entries of the PyPA advisory database are included, so it works offline.
- **Command line, GitHub Action and MCP server** use the same rules without the website.
- **Live progress** of a scan with server-sent events.
- **New and fixed findings** compared with the last scan, even when lines moved.
- **Decisions:** accept a finding or mark it as a false positive. Later scans remember it.
- **Quality score and gate:** 0 to 100, with a minimum score per project.
- **Bug risk** per function with the reasons, for projects with Git history.
- **Reports** as CSV and SARIF (the format GitHub code scanning reads).
- Background worker, notifications, search, filters, audit log, user management, dark theme, mobile layout.

The submitted code is only parsed. It is never executed.

## How good are the security rules?

The [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython) has 1,230 small
web pages. About a third of them really have a problem, the others only look like it. The rules were
developed with one half of the pages and measured with the other half:

| 615 pages that were not used for development | Real problems found | False alarms |
| --- | --- | --- |
| Version 1 (patterns only) | 19.7% | 5.7% |
| **Version 2 (data flow analysis)** | **88.6%** | **11.4%** |

Both halves come from the same authors and look alike, so real projects are harder. To check for
noise, the rules also ran over 8 open source projects with 1,621 files: 3 findings with a way.
Weak spots: open redirects (8 of 13 harmless pages reported), and there is no rule for trust boundaries yet.

## How good is the risk model?

Two models work together, a logistic regression and gradient boosted trees (LightGBM). They see 44
features: size and shape of the function, and what happened to the file and to the function itself in
one year of Git history. They were trained on **247,217 functions from 20 open source projects**.

Result on 5 projects that were not used for training or model selection (35,017 functions):

| Measure | Model | Version 1 | Longest function first |
| --- | --- | --- | --- |
| Bugs found when reading 20% of the code | **25.7%** | 22.9% | 17.5% |
| Average precision | **0.122** | 0.105 | 0.106 |
| ROC AUC | 0.723 | 0.708 | **0.732** |
| Lift in the top 10% of functions | 3.5x | 3.1x | **3.6x** |

**Be honest about this:** the model finds 47% more bugs for the same amount of reading, but over the
whole list it is *not* better than sorting functions by length. The app shows this table to its users,
and it makes no prediction for code without Git history, because there it did not help.

Limits: a commit counts as a bug fix when its message says so, which is not always right. The five
test projects were also the test for version 1, so they are not completely fresh.

## Technology

| Part | Used |
| --- | --- |
| Frontend | React 19, TypeScript, Tailwind CSS, TanStack Query, Vite |
| Backend | Python 3.13, FastAPI, SQLAlchemy 2, Alembic, Pydantic |
| Analysis | Python `ast`, tree-sitter, own data flow analysis, Git |
| Connections | Command line, GitHub Action, SARIF, MCP server, server-sent events |
| Database | PostgreSQL 17 (also the job queue), Redis (optional: cache and rate limits) |
| Machine learning | scikit-learn, LightGBM, SHAP values |
| Testing | Pytest with a real PostgreSQL, Vitest, Playwright |
| Delivery | Docker, Docker Compose, GitHub Actions |

## Architecture

```mermaid
flowchart LR
  B[React app] -->|JSON| A[FastAPI routes]
  A -->|new scan, status queued| D[(PostgreSQL)]
  W[Worker loop] -->|takes the oldest scan| D
  W --> S[Sources: snippet, zip, GitHub]
  S --> R[Rules, data flow, dependencies]
  S --> H[Git history of one year]
  R --> M[Risk model]
  H --> M
  R --> F[Automatic fixes]
  R --> D
  C[Command line, GitHub Action, MCP] --> R
  M --> D
```

A scan can take some seconds, so the API only stores it with the status `queued`. The worker takes it
with `SELECT ... FOR UPDATE SKIP LOCKED`. The page gets the progress live with
server-sent events.

## Database

```mermaid
erDiagram
  USERS ||--o{ PROJECTS : owns
  PROJECTS ||--o{ SCANS : has
  PROJECTS ||--o{ DECISIONS : remembers
  SCANS ||--o{ SOURCE_FILES : contains
  SOURCE_FILES ||--o{ FINDINGS : has
  SOURCE_FILES ||--o{ FUNCTION_RESULTS : has
  USERS ||--o{ NOTIFICATIONS : receives
  USERS ||--o{ REFRESH_TOKENS : has
  USERS ||--o{ AUDIT_LOGS : causes
```

## Run it

### With Docker (easiest)

```bash
cp .env.example .env
```

Fill in `JWT_SECRET`, `POSTGRES_PASSWORD` and `DEMO_PASSWORD` in `.env`, then:

```bash
docker compose up --build -d
```

```bash
docker compose exec app python -m app.cli seed
```

Open http://localhost:8000. Demo accounts: `dev@example.com` and `admin@example.com`.

### On a phone, tablet or another computer

1. Connect both devices to the same Wi-Fi and open **Settings** in the app.
2. Type the IP address of the computer (Windows: `ipconfig`, Linux: `hostname -I`) and scan the QR code with the phone.
3. The phone opens `https://<IP address>:8402`. The first time it warns about the certificate, because the
   computer made it itself: choose "Advanced" and continue.

The layout changes with the screen: a bar at the bottom on phones, a menu button on tablets, a fixed menu on laptops.
"Add to Home Screen" puts the app on the phone. A real installation with an offline copy needs a trusted certificate,
so it works on `localhost` and after a deployment. A browser test opens every page in five sizes, from 360 to 1920 pixels.
If the phone finds no page, allow port 8402 in the firewall of the computer.

### Without Docker

You need Python 3.13, Node 22, Git and PostgreSQL. Create a database called `codeguard` and set
`DATABASE_URL` and `JWT_SECRET` in `.env`.

```bash
cd backend && python -m venv .venv && source .venv/bin/activate && pip install -r requirements-dev.txt
```

```bash
alembic upgrade head && python -m app.cli seed && uvicorn app.main:app --reload
```

In a second terminal:

```bash
cd frontend && npm install && npm run dev
```

Open http://localhost:5173.

### On the command line

This needs no database and no account:

```bash
cd backend && pip install -r requirements-check.txt && python -m app.check ../../my-project
```

`--fix` repairs what has one clear solution, `--fail-on high` sets when the exit code is 1, and
`--sarif result.sarif` writes a report. `action.yml` uses the same command in GitHub Actions. The page
**Integrations** in the app has the settings for GitHub and for AI assistants to copy.

### Environment variables

| Name | Needed | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | yes | PostgreSQL address |
| `JWT_SECRET` | yes | At least 32 random characters |
| `ENVIRONMENT` | no | `production` turns on secure cookies (needs HTTPS) |
| `REDIS_URL` | no | Without it, cache and limits stay in memory |
| `DEMO_PASSWORD` | no | Password for the demo accounts |

## Tests

```bash
cd backend && pytest
```

```bash
cd frontend && npm test
```

```bash
cd frontend && BASE_URL=http://localhost:8000 DEMO_PASSWORD=your-demo-password npm run e2e
```

`pytest` needs a PostgreSQL server at `postgres:postgres@localhost:5432` (or set
`TEST_DATABASE_URL`). See [DEVELOPMENT_PROGRESS.md](DEVELOPMENT_PROGRESS.md) for the last results.

## API

Interactive documentation is at `/api/docs`. Main routes (all start with `/api/v1`):

| Method and path | What |
| --- | --- |
| `POST /auth/register`, `/auth/login`, `/auth/refresh`, `/auth/logout` | Sessions |
| `GET, POST /projects`, `GET, PUT, DELETE /projects/{id}` | Projects |
| `POST /projects/{id}/scans/snippet`, `/zip`, `/github` | Start a scan (answers 202) |
| `GET /scans/{id}`, `/scans/{id}/findings`, `/functions`, `/files` | Results |
| `GET /files/{id}` | Source code with findings |
| `PUT /findings/{id}/decision` | Accept, false positive, open again |
| `GET /findings/{id}/fix`, `/scans/{id}/fixes.patch` | Automatic fix for one finding or all |
| `GET /scans/{id}/events` | Live progress (server-sent events) |
| `GET /scans/{id}/report.csv`, `/report.sarif` | Reports |
| `GET /dashboard`, `/rules`, `/model-card`, `/benchmark` | Overview, rule list, test results |
| `/admin/users`, `/admin/audit`, `/admin/overview` | Administration |

## Train the model again

`backend/ml/data/functions.csv.gz` holds the mined data, so this is enough (about one minute):

```bash
cd backend && python -m ml.train
```

`ml/mine.py` creates that file from Git clones of the 20 projects.

## Update and test the security rules

```bash
cd backend && python -m tools.update_advisories
```

```bash
git clone https://github.com/OWASP-Benchmark/BenchmarkPython /tmp/benchmark && cd backend && python -m tools.owasp_benchmark /tmp/benchmark
```

## Deploy and publish

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and [docs/GITHUB.md](docs/GITHUB.md).

## License

MIT. The list of vulnerabilities comes from the Python Packaging Advisory Database (CC-BY 4.0). The training data contains only numbers calculated from public repositories, not their code.
