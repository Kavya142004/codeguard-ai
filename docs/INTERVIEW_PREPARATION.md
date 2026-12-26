# Resume and interview preparation

Read the code before you use this. If you cannot explain a line below in your own words, look at
the file that is named next to it.

## Resume entry

**CodeGuard AI: Code Review and Bug Risk Prediction** | Python, FastAPI, React, TypeScript, PostgreSQL, tree-sitter, LightGBM, MCP, Docker

- Built a static analysis platform for Python, JavaScript and TypeScript whose data flow analysis finds 88.6% of the vulnerabilities on held-out OWASP Benchmark pages (pattern matching: 19.7%) with 11.4% false alarms.
- Mined the Git history of 20 open source projects (247,217 functions) to train an explainable bug-risk model (LightGBM and logistic regression, SHAP) that finds 47% more bugs than a size-based ranking when reviewing 20% of the code on 5 unseen projects.
- Added verified automatic fixes, a check against 7,665 known package vulnerabilities, a GitHub Action, an MCP server for AI assistants and a PostgreSQL job queue with live progress, covered by 89 backend, 15 frontend and 6 browser tests.

## 60-second explanation

"CodeGuard reviews Python, JavaScript and TypeScript code. The heart is a data flow analysis: it marks
the input of a user and follows it through variables and functions until it reaches something dangerous,
like an SQL query. So the finding shows the whole way and not only a suspicious line. On the half of the
OWASP Benchmark that I kept for the test it finds 89% of the real problems, my first version with simple
patterns found 20%. Many findings can be repaired automatically, and the repaired file is checked again
before I show the fix. For GitHub projects a model also predicts which functions will need a bug fix. I
built the training data myself from the history of 20 projects. The same rules run on the command line,
in pull requests and as an MCP server, so an AI assistant can check the code that it just wrote."

## Architecture in short

React page, then FastAPI route (checks owner), then a row in `scans` with status `queued`. The worker
locks the oldest row, reads the source, runs rules and metrics, asks the model, saves everything in one
transaction and creates a notification.

## 23 questions and answers

1. **What is an AST and why not regular expressions?** The abstract syntax tree is the structure of the code after parsing. With it, `eval` in a comment or a string does not match, and I can see that an argument is a constant.
2. **How do you find SQL injection?** In two steps. `analysis/rules.py` finds `.execute()` with a text that is put together: a suspicion. `analysis/dataflow.py` checks if input of a user is part of this text. Then it is critical and shows the way.
3. **What is taint analysis?** Every value from outside is marked as unsafe. Assignments and calls pass the mark on, `int()` or `escape()` remove it. If it reaches a dangerous call, that is a finding. For functions I remember which parameters reach something dangerous, so it works across functions. Limits: one file at a time, and unknown functions count as safe.
4. **How do you know that a finding is new?** The fingerprint is a hash of rule, path, function name and the line's text, but not the line number (`make_fingerprint` in `services/scanner.py`).
5. **What if the same line appears twice in a function?** A counter is part of the hash.
6. **Why a queue in PostgreSQL and not Celery?** It is one table and one loop, and I do not need another server. For thousands of scans per minute I would use a real message queue.
7. **What does SKIP LOCKED do?** If another worker has locked a row, the query takes the next one instead of waiting. So two workers never do the same scan.
8. **What happens if the server crashes during a scan?** The row stays `running`. After 10 minutes the next worker takes it again. Results are saved in one transaction, so there are no half results.
9. **How do you protect against zip bombs?** I read each file with a limit and count the real bytes, because the size in the zip header can be wrong. Files are never written to disk.
10. **What is SSRF and how do you prevent it?** An attacker gives a URL that makes the server call an internal address. I accept only `https://github.com/owner/name` with a strict pattern and build the download URL myself.
11. **Can uploaded code run on your server?** No. `ast.parse` only reads it.
12. **How did you create labels?** A function is buggy if a bug-fix commit changed it in the months after the snapshot. It is similar to the SZZ idea, but simpler.
13. **What is data leakage and how did you avoid it?** Using information from the future or from the test set. Features use only commits before the snapshot date, and whole projects are either in training or in test (GroupKFold).
14. **Why not accuracy?** Only 3 to 4% of functions are buggy. A model that always says "clean" has 96% accuracy and is useless.
15. **What is average precision?** The area under the precision-recall curve. It shows how good the top of the ranking is when positives are rare.
16. **Is your model better than a simple baseline?** Where it matters, yes: it finds 25.7% of the bugs in 20% of the code, against 17.5% when sorting by length, and the average precision is better. The AUC over the whole list is slightly worse (0.723 against 0.732).
17. **Then why keep it?** Reviewers have limited time per line, not per function, and there it helps. It also gives reasons. But it is a hint and the app says so.
18. **Why two models together, and what are SHAP values?** Together they had the best average precision in cross-validation. A SHAP value says how much one feature moved the prediction. All values add up exactly to the score, and a test checks that.
19. **Why no prediction for zip files?** Without Git history the model was not better than counting lines, so I show nothing instead of a guess.
20. **What is MCP?** An open protocol that lets AI assistants use programs as tools. My server offers three: check code, fix code and explain a rule. It gets text and never opens files.
21. **How do you know that an automatic fix is right?** It changes only the affected call. Then the file is analyzed again: the finding must be gone and no new one may appear. That does not prove that the program still does the same, so a person has to read it.
22. **How did you measure false alarms?** With the OWASP Benchmark, where two thirds of the pages are harmless but look dangerous, and by reading the findings in 8 well-known projects.
23. **Why tree-sitter?** Python has a parser for its own code, but not for JavaScript. tree-sitter is fast, and it still gives a tree when the code has a mistake.

## Questions about devices

- **How does the app work on different devices?** One React app with responsive Tailwind classes. Phones get a bar at the bottom, tablets a menu button, laptops a fixed menu. `frontend/e2e/devices.spec.ts` opens every page in five sizes and fails when something is too wide.
- **What makes it installable?** A manifest with name and icons, and a service worker (`frontend/public/sw.js`) that keeps the files of the app. It never saves answers of the API, because they can hold personal data.
- **Why is there a Caddy container?** Browsers give the camera, the sensors and the service worker only to HTTPS or `localhost`. Caddy makes a certificate for the home network and passes the requests to the app.

## Challenges and solutions

| Challenge | Solution |
| --- | --- |
| Models with code metrics alone did not beat function length | Added Git history features, and tested against the baseline every time |
| Cross-validation looked better than the final test | Reported the final test, changed the text in the app, and limited where predictions are shown |
| Old problems looked new when lines moved | Fingerprints without line numbers |
| Many harmless lines were reported because the input was checked before | Learned to recognize checks that leave the function, and branches that can never run |
| A fix with a new line moved the accepted findings below | Repair from the last line to the first (a test found it) |
| Downloading full Git history is slow | Clone only one year |

## Possible improvements

- Data flow across files and for JavaScript, vulnerabilities of npm packages.
- Private repositories with a GitHub App.
- Better labels from issue trackers instead of commit messages.
