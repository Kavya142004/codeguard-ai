# Project plan

**Problem.** Reviewers have little time. Dangerous patterns are easy to miss, linters print long lists
of old problems, and nobody knows which part of a large change deserves the most attention.

**Solution.** Check code automatically, show only what is new, explain every finding with a fix, and
rank functions by the chance that they need a bug fix.

**Users.** Developers and small teams, and an administrator for user accounts.

## Functional requirements

1. Projects with a name, an optional GitHub address and a minimum score.
2. Scan a snippet, a zip file or a public GitHub repository in the background.
3. Findings with severity, position, explanation and fix. Search and filters.
   Security findings show the way of the input. Simple findings can be repaired automatically.
4. Compare with the last scan of the same source: new and fixed findings.
5. Accept findings or mark false positives. The decision is kept for later scans.
6. Risk prediction with reasons for projects with Git history.
7. Reports as CSV and SARIF, notifications, dashboard, live progress.
8. The same rules on the command line, in GitHub Actions and for AI assistants (MCP).
9. Known vulnerabilities in the packages of a project.

## Non-functional requirements

- Security: code is never executed, zip files are limited while reading, only `github.com/owner/name`
  addresses are allowed, projects of others answer 404.
- Reliability: a scan that stops halfway is taken again after 10 minutes, network errors are tried 3 times.
- Honest AI: the app shows the comparison with the simple baseline, also where the baseline wins.

## Score

`100 / (1 + p / 60)`, where `p` is the penalty per 1,000 lines: critical 10, high 5, medium 2, low 0.5.
Files under 200 lines count as 200. The gate needs the minimum score **and** no open critical finding.

## How the data flow analysis works

1. Every value gets a **taint**: where it comes from and the way from there. `request.args` is input.
2. Assignments, text with `{values}`, `+` and known functions pass the taint on. `int()`, `escape()` or
   a check that leaves the function (`if not name.isalnum(): return`) remove it.
3. After an `if` a variable can have the value of both branches. A branch that can never run is skipped.
4. For each function we remember which parameters reach a dangerous call. The caller then knows it too.
5. When input reaches a dangerous call, the finding gets the whole way.

It looks at one file at a time and does not follow attributes of objects between functions.

## How the training labels were made

For each project we took the state at several dates between 2017 and 2025, measured every function,
and then looked at the commits of the following months. If a commit with a message like "fix crash"
changed lines of the function, the function counts as buggy. Features only use information from
before the date. Five whole projects were kept for the test.

## Folder structure

```
backend/
  app/analysis/   files.py (start here), rules, dataflow, javascript, dependencies, fixes, metrics, history
  app/check.py    command line
  app/mcp_server.py  tools for AI assistants
  app/services/   read sources, run scans, notifications
  app/api/        routes: check input and owner, call services
  app/db/         tables and database session
  app/core/       settings, security, errors, cache, logging
  app/ml/         risk prediction and the trained model
  app/demo/       example code with mistakes for the demo scans
  ml/             data mining and training
  tools/          vulnerability list, OWASP Benchmark
  alembic/        database migrations
  tests/
frontend/src/     pages, components, lib, test
frontend/e2e/     browser test
```
