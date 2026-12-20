# Grouped generation results (Stage 1 fixed test)

## Sources

- predictions: `data\external\t5_stage1_resume6_eval_output\predictions.jsonl`
- flow metadata: `data\external\seed45_split\flow_test.jsonl`

Metrics are per-row sentence BLEU and ROUGE-L F1 averaged inside each group; `weak` is the share of rows with ROUGE-L < 0.2.

## By reference length

| Group | n | BLEU | ROUGE-L | Weak |
|---|---:|---:|---:|---:|
| medium reference (Q1-Q3) | 1375 | 0.1165 | 0.2657 | 70% |
| short reference (< Q1) | 44 | 0.0720 | 0.1671 | 93% |
| long reference (> Q3) | 130 | 0.0297 | 0.1498 | 98% |

## By prediction failure mode

| Group | n | BLEU | ROUGE-L | Weak |
|---|---:|---:|---:|---:|
| all 3 phases present | 1486 | 0.1111 | 0.2577 | 72% |
| duplicated Explore | 499 | 0.0744 | 0.1946 | 76% |
| duplicated Experiment | 48 | 0.0320 | 0.1554 | 98% |
| missing Exploit phase | 63 | 0.0335 | 0.1466 | 98% |
| duplicated Exploit | 1 | 0.0627 | 0.1351 | 100% |

## By CAPEC group

| Group | n | BLEU | ROUGE-L | Weak |
|---|---:|---:|---:|---:|
| CAPEC-198 XSS Targeting Error Pages | 1 | 0.6807 | 0.7270 | 0% |
| CAPEC-76 Manipulating Web Input to File System Calls | 431 | 0.2516 | 0.4727 | 33% |
| CAPEC-139 Relative Path Traversal | 2 | 0.0697 | 0.2571 | 50% |
| CAPEC-597 Absolute Path Traversal | 4 | 0.0683 | 0.2518 | 50% |
| CAPEC-231 Oversized Serialized Data Payloads | 24 | 0.1074 | 0.2059 | 88% |
| CAPEC-111 JSON Hijacking (aka JavaScript Hijacking) | 277 | 0.0543 | 0.1865 | 99% |
| CAPEC-108 Command Line Execution through SQL Injection | 499 | 0.0552 | 0.1711 | 76% |
| CAPEC-640 Inclusion of Code in Existing Process | 8 | 0.0558 | 0.1596 | 75% |
| CAPEC-143 Detect Unpublicized Web Pages | 3 | 0.0481 | 0.1560 | 100% |
| CAPEC-95 WSDL Scanning | 24 | 0.0334 | 0.1510 | 100% |
| CAPEC-43 Exploiting Multiple Input Interpretation Layers | 54 | 0.0264 | 0.1491 | 100% |
| CAPEC-74 Manipulating State | 1 | 0.0127 | 0.1462 | 100% |
| CAPEC-144 Detect Unpublicized Web Services | 2 | 0.0411 | 0.1433 | 100% |
| CAPEC-127 Directory Indexing | 70 | 0.0289 | 0.1415 | 100% |
| CAPEC-141 Cache Poisoning | 5 | 0.0523 | 0.1409 | 100% |
| CAPEC-653 Use of Known Operating System Credentials | 114 | 0.0535 | 0.1407 | 100% |
| CAPEC-666 BlueSmacking | 7 | 0.0493 | 0.1298 | 100% |
| CAPEC-661 Root/Jailbreak Detection Evasion via Debugging | 11 | 0.0627 | 0.1271 | 100% |
| CAPEC-12 Choosing Message Identifier | 12 | 0.0194 | 0.1131 | 100% |

## By reference step count

| Group | n | BLEU | ROUGE-L | Weak |
|---|---:|---:|---:|---:|
| 4 step(s) | 1019 | 0.1370 | 0.2973 | 60% |
| 2 step(s) | 24 | 0.1074 | 0.2059 | 88% |
| 3 step(s) | 392 | 0.0483 | 0.1741 | 99% |
| 5 step(s) | 114 | 0.0535 | 0.1407 | 100% |

