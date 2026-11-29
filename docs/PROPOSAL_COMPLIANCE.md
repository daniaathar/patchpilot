# Proposal mapping — Class 2 Group 8

The three-page proposal requires seven named functional modules (acceptance text says six). All seven are retained. This is a local system, not production deployment.

| Requirement | Implementation | Evidence |
|---|---|---|
| FR1 | Validated CSV/JSON imports, upload caps, row errors | additional.test.js, tfinal.test.js, manual guide |
| FR2 | CVE + asset deduplication, oldest firstSeen, explicit reasons | t1_dedupe.test.js, evaluate_rules.js |
| FR3 | Context-based score, thresholds, version and saved configuration | additional.test.js, final_improvements.test.js |
| FR4 | Configurable SLA, overdue flags, reopened deadlines, expiry | sla.test.js, tfinal.test.js, final_improvements.test.js |
| FR5 | Rule-based team assignment and explanation | owner.test.js |
| FR6 | Controlled pending verification, pass/fail evidence and history | workflow.test.js, retest.test.js, final_improvements.test.js |
| FR7 | Counts, severity/status charts, filters and export | metrics.test.js, manual guide |
| Authorization and secure handling | Three roles, sessions, bcrypt, CSRF, rate limits, audit, safe errors | t6_auth.test.js, tfinal.test.js, final_improvements.test.js |
| Quantitative evaluation | Labelled duplicate/invalid examples, coverage of priority classes, measured latency | evaluate_rules.js, rule-evaluation.json |
| Deliverables | Existing diagram, threat model, guides, report and demo preserved/updated | docs/ |

Acceptance requires at least 80% automated tests and no unresolved critical security defects. See test output for actual results; passing tests are not a penetration test or proof of absence of vulnerabilities. Browser and Windows regression, screenshot collection and final review remain required. The old 133/133 run is a baseline, not proof of this release.
