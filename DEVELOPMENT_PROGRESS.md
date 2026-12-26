# Development progress

| Phase | Status |
| --- | --- |
| 1 Planning and architecture | Done |
| 2 Frontend | Done |
| 3 Backend | Done |
| 4 Database | Done |
| 5 Machine learning | Done |
| 6 Security and performance | Done |
| 7 Testing | Done |
| 8 Docker | Done. Online deployment: **not done**, needs your hosting account |
| 9 Documentation | Done. Publishing: `docs/GITHUB.md` |
| 10 Resume and interview | Done |

## Version 2

| New | Where |
| --- | --- |
| Data flow analysis (19.7% to 88.6% found on held-out OWASP pages) | `app/analysis/dataflow.py`, `constants.py` |
| JavaScript and TypeScript with tree-sitter | `app/analysis/javascript.py` |
| Automatic fixes that are checked again | `app/analysis/fixes.py` |
| Known vulnerabilities in packages | `app/analysis/dependencies.py` |
| Command line, GitHub Action, MCP server | `app/check.py`, `action.yml`, `app/mcp_server.py` |
| History of each function, LightGBM and SHAP | `app/analysis/history.py`, `app/ml/predictor.py` |
| Live progress, phones and tablets, installable app | `app/api/scans.py`, `frontend/public` |

## Last test run

| Tests | Result |
| --- | --- |
| Backend (Pytest, PostgreSQL 17) | 89 passed |
| Frontend (Vitest) | 15 passed |
| Browser (Playwright, against the Docker container) | 6 passed |
| Docker image | builds, container is healthy, migrations and seed work |

## Known limits

- No password reset by email (needs a mail provider).
- The data flow analysis works for Python only and looks at one file at a time. For JavaScript and TypeScript there are pattern rules.
- Vulnerabilities are checked for Python packages with a fixed version, not for npm packages.
- Only public GitHub repositories.
- The risk model beats a simple size ranking in "bugs found per line read" and average precision, not in ROC AUC (see README).
- The Docker image is large (about 2 GB on disk), because it contains Git and the machine learning libraries.
- The GitHub Actions workflow and `action.yml` had not run on GitHub yet when this was written. The command they call is tested.

## Next step

Publish to GitHub and deploy (see `docs/DEPLOYMENT.md`).
