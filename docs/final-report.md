# PatchPilot: Vulnerability Remediation Manager
Class 2, Group 8 | Rida, Hareem, Easha, Dania

## 1. Problem and scope
PatchPilot turns authorized synthetic scanner exports into validated, deduplicated, prioritized, assigned and verified remediation work. It does not scan, exploit or patch real systems. Its seven modules are import, deduplication, context scoring, SLA, ownership, retest evidence and metrics (FR-1–FR-7). See `PROPOSAL_COMPLIANCE.md` for traceability.

## 2. Architecture and security
The browser presents validated inputs and explainable outputs; Express enforces sessions, roles, CSRF and safe errors; independent engine functions implement policies; SQLite persists findings, configuration and append-only audit records; synthetic fixtures and tests supply reproducible inputs. See `PatchPilot_Data_Flow_Diagram.pptx` and `threat_model.md` for trust boundaries and mapped threats. The final local server uses a random per-process session secret by default, binds to loopback, stores bcrypt hashes and restricts self-registration to explicit synthetic-demo opt-in. Audit rows have update/delete protection in the schema, not cryptographic tamper-proofing. The original public demo users are intentionally retained for coursework. No production deployment is claimed.

## 3. Decision logic and interface
The default score is CVSS × 6 + asset criticality points (0/10/20/30) + 10 for internet-facing assets, capped at 100. Priority bands start at 40, 60 and 80. Reasons, algorithm version, weights and thresholds are stored for new scores; recalculation retains historical decisions. Owner assignment uses asset prefixes. Default SLA days are 7/14/30/90 for Critical/High/Medium/Low. The workflow is open → in_progress → awaiting_retest → fixed on pass or reopened on fail. A failed retest starts a fresh SLA period; accepted risk requires a reason and future date and reopens at expiry. Viewer, Analyst and Admin have distinct server-enforced permissions. The existing navy/violet interface includes landing, sign-in, registration, dashboard, import, finding details and admin. Active SLA compliance is the proportion of active findings not overdue, not historical on-time resolution. Reopen rate is currently reopened findings divided by all findings.

## 4. Results and evidence
The final automated suite ran twice in the Linux Node.js 22.16.0 environment, with **139/139 passing**, no skipped or cancelled tests. See `final-test-output.txt` and `final-test-rerun.txt`. This exceeds the proposal's minimum 80%; it does not establish absence of all critical defects. Browser and Windows regression remain for the team to execute.

| Case | Input | Expected | Actual | Evidence | Result |
|---|---|---|---|---|---|
| T1 | sample_good.csv, repeated | 17 unique, 3 duplicate; repeat 0 new | 17/3 and 0/20 | T1, TF-4 | Pass |
| T2 | Critical 7-day SLA, then 5 days | Due Oct 8 then Oct 6 | Dates matched and audit recorded | TF-10, sla.test.js | Pass |
| T3 | Analyst/admin risk acceptance, expired date | Analyst denied; admin allowed; expiry reopens | Assertions passed | final_improvements.test.js | Pass |
| T4 | Analyst marks false positive with reason | Excluded from active overdue | Workflow and metrics assertions passed | workflow.test.js, metrics.test.js | Pass (engine) |
| T5 | Pending retest fails, then passes after new work | Reopened with new SLA; pass persists fixedAt | API assertions passed | final_improvements.test.js | Pass |
| T6 | Viewer/analyst restrictions | 403, denial logged | Role checks and import denial matched | t6_auth.test.js, TF-3b, TF-6 | Pass |
| T-final | Invalid, oversized, unsupported, missing CSRF, repeated upload, recovery | Safe errors; no unintended inserts; persistent records | 16/16 original integration tests passed | tfinal.test.js | Pass |
| Registration | Missing CSRF, role injection, weak password, duplicate, disabled mode | Denied; successful account viewer only, hash stored | API and DB assertions passed | final_improvements.test.js | Pass |

The migration was also run twice on a private copy of the supplied database: 17 findings and 4 users were retained and all four new columns existed. The database is not packaged. Screenshot evidence for the redesigned final release should be collected by the team using `TESTING_GUIDE.md`; historical screenshots must not be presented as new evidence.

## 5. Quantitative evaluation
`evaluate_rules.js` uses independently assigned labels on synthetic cases. A positive is a duplicate or invalid record, respectively. For each 100-case dataset: TP 50, TN 50, FP 0, FN 0. Six labelled priority examples correctly covered all four priority categories (6/6). This is controlled scenario coverage, not code coverage or real-world detection accuracy. Ten timed runs of JSON parse + dedupe + score on 1,000 records gave median 8.46 ms (min 5.13, max 19.89). A separate 1,000-record score + SLA + owner + metrics run took 14.69 ms. Raw results: `rule-evaluation.json`, `full-benchmark.txt`. Hardware and run variation apply; rerun locally before presenting results as Windows measurements.

## 6. Limitations, ethics and delivery
Use only synthetic data locally; retest results are supplied evidence, not actual scanner actions. The risk model is transparent and configurable, not predictive. Historical configuration missing from the old database cannot be reconstructed with certainty. Expired risks reopen on authenticated access, not a background timer. Registration is off by default; shared dataset access is only appropriate for a controlled local demo. Known demo credentials, HTTP loopback and in-memory sessions are not production architecture. See `limitations_and_ethics.md`, `setup_guide.md`, `user-guide.md`, `admin-guide.md`, `demo-script.md` and `TESTING_GUIDE.md`. Before submission, execute the final browser checks, collect screenshots, rerun tests on the assessment laptop, and review threat model/diagram and all report claims with team members.
