# PatchPilot

Vulnerability Remediation Manager | Class 2, Group 8
Team: Rida (backend), Hareem (engine A), Easha (engine B), Dania (frontend + docs)

Flow: **Upload > Clean > Rank > Time > Owner > Check again > Count**

Local synthetic coursework demo, using Node.js 22, Express, SQLite, HTML/CSS/JavaScript and Chart.js.

## Run

```powershell
npm ci
npm start
```

Open http://localhost:3000. See [setup guide](docs/setup_guide.md) for demo accounts, optional registration, backup and migration. The project is not intended for network deployment or real vulnerability data.

## Evaluate

```powershell
npm test
node evaluate_rules.js
node full_bench.js
```

- `engine/`: import, deduplication, scoring, SLA, ownership, workflow, retest, metrics.
- `server/`: API, authentication, SQLite and audit logging.
- `frontend/`: original navy/violet interface and role-specific pages.
- `fixtures/`, `tests/`: synthetic examples and tests.
- `docs/`: setup, guides, proposal mapping, evaluation, threat model, report and demo script.

Read [CHANGELOG](CHANGELOG.md) and [manual testing guide](docs/TESTING_GUIDE.md) before evaluating. Never commit databases, session secrets, node_modules or real scanner exports.
