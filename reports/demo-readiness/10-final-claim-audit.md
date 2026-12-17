# Final claim audit

| Claim | Evidence | Status | Allowed wording |
|---|---|---|---|
| Local checkout is merged target | Local HEAD + GitHub API | VERIFIED IN SOURCE | “Local main and remote main were both `73cc7e6` at preflight.” |
| GUI page/form and flows work | Chrome Playwright at localhost; screenshots | BROWSER VERIFIED | “The listed scenarios worked in the rehearsed local session.” |
| GUI uses no external API during rehearsal | Browser request list | BROWSER VERIFIED | “Observed requests were localhost only in this session.” Not a universal network sandbox claim. |
| GUI health status and reference-only mode | Browser `/health` 200, `generator=disabled` | LOCAL RUNTIME VERIFIED + BROWSER VERIFIED | “Health reported generator disabled.” |
| CAPEC candidate behavior is scientifically relevant | No independent broad relevance labels in this phase | NOT EVALUATED | Say only it ranks candidates linked through CWE. |
| CAPEC ranking method is best | Ranking policy remains undecided | NOT EVALUATED | Do not choose a winner. |
| Fake sample represents real CVE | Fixture says fake; browser badge | VERIFIED IN SOURCE + BROWSER VERIFIED (false claim rejected) | Call it fake/sample fixture only. |
| ExploitDB direct match proves executable exploit | Metadata only; no exploit execution | NOT EVALUATED | Exact metadata match only. |
| Raw source URL safety | Source validator and 47 focused remediation tests; browser only valid UI paths | UNIT TESTED / INTEGRATION TESTED | Hostile URI behavior tested in test client; not browser-injected. |
| T5-generated output is valid | No inference in D.3 | NOT RUN / NOT EVALUATED | Reference-only; generated flow not validated. |
| Seed-45 is fixed test | Metrics/status validation; notebook intends test input; no source/eval manifest | BLOCKED / PROVENANCE_UNVERIFIED | Do not cite as verified fixed-test metric. |
| Seed-45 artifact contains 1,549 rows | Counted predictions and metadata | VERIFIED IN SOURCE | “The output has 1,549 rows.” Does not establish split membership. |
| Human evaluation supports quality | Completed review sheets N=0 | NOT EVALUATED | Human evaluation has not been conducted. |
| FLAN-T5 has a result | Prepared, not run | NOT EVALUATED | No result available. |
| SBERT comparison exists | Missing input/model; blocked | BLOCKED / NOT EVALUATED | No comparative result. |
| Frozen demo integrity | Freeze verification, 14 hashes | UNIT TESTED / LOCAL RUNTIME VERIFIED | “Artifact integrity verified; verdict remains SIMULATED.” |
| CLI sample is a real exploit workflow | CLI reports rule_based/SIMULATED | LOCAL RUNTIME VERIFIED | “Rule-based simulation, five steps.” |
| Local Docker lab passed | Not run in D.3 | NOT RUN | Do not claim local Docker pass. |
| Docker CI passed | GitHub Actions run #81 exact SHA, success | CI VERIFIED | “Remote CI Docker integration passed in run #81.” |
| Paper alignment 47.7 means science reproduced | Rubric states implementation coverage | NOT COMPARABLE | Use “implementation coverage rubric 47.7/100.” |
| Accessibility is WCAG compliant | No screen reader/automated scanner/full contrast audit | NOT TESTED | Only list observed keyboard/labels/responsive behavior. |

Ranking policy remains `UNDECIDED`; no similarity score is a probability; `is_verified_exploit` stays false absent independent evidence.
