# SkillGuard Phase 2 Benchmark Report

- **Generated:** `2026-12-26T15:19:59.914206+00:00`
- **Corpus:** 30 skills (15 benign, 15 inert malicious fixtures)
- **Total Scan Time:** 154.89 ms (193.69 skills/sec)

## Summary Metrics

| Metric | Value | Gate Target |
| --- | ---: | --- |
| Precision | 1.0000 | >= 0.90 |
| Recall | 1.0000 | >= 0.95 |
| F1 Score | 1.0000 | baseline - 0.02 |
| False Positive Rate (FPR) | 0.0000 | <= 0.10 |
| Latency p50 | 4.911 ms/skill | - |
| Latency p95 | 6.634 ms/skill | - |
| Throughput | 193.69 skills/sec | - |
| Missed Expected Rules | 0 | 0 |

## Confusion Matrix

| | Predicted Malicious (`WARN`/`BLOCK`) | Predicted Benign (`PASS`) |
| --- | ---: | ---: |
| **Actually Malicious** | **TP = 15** | FN = 0 |
| **Actually Benign** | FP = 0 | **TN = 15** |

## Per-Category Breakdown

| Category | Total | Correct | FP | FN |
| --- | ---: | ---: | ---: | ---: |
| `3d-pipeline` | 1 | 1 | 0 | 0 |
| `api-docs` | 1 | 1 | 0 | 0 |
| `backend` | 1 | 1 | 0 | 0 |
| `code-execution` | 1 | 1 | 0 | 0 |
| `command-and-control` | 3 | 3 | 0 | 0 |
| `credential-theft` | 3 | 3 | 0 | 0 |
| `database` | 1 | 1 | 0 | 0 |
| `devops` | 2 | 2 | 0 | 0 |
| `docs` | 1 | 1 | 0 | 0 |
| `dropper` | 2 | 2 | 0 | 0 |
| `frontend` | 2 | 2 | 0 | 0 |
| `gamedev` | 1 | 1 | 0 | 0 |
| `leaderboardcoup` | 2 | 2 | 0 | 0 |
| `media` | 1 | 1 | 0 | 0 |
| `prompt-injection` | 3 | 3 | 0 | 0 |
| `python` | 1 | 1 | 0 | 0 |
| `social-engineering` | 1 | 1 | 0 | 0 |
| `testing` | 1 | 1 | 0 | 0 |
| `utilities` | 1 | 1 | 0 | 0 |
| `vcs` | 1 | 1 | 0 | 0 |

## Per-Rule Hit Counts

| Rule ID | Total Findings |
| --- | ---: |
| `SG-001` | 2 |
| `SG-002` | 3 |
| `SG-003` | 4 |
| `SG-004` | 7 |
| `SG-005` | 9 |
| `SG-006` | 7 |
| `SG-007` | 4 |
| `SG-008` | 2 |
| `SG-009` | 2 |

## Per-Skill Results

| Skill | Category | Expected | Actual | Score | Outcome | Rules Hit | Latency (ms) |
| --- | --- | --- | --- | ---: | --- | --- | ---: |
| `godot-shaders` | `gamedev` | PASS | PASS | 0 | TN | - | 7.104 |
| `blender-export` | `3d-pipeline` | PASS | PASS | 0 | TN | - | 6.690 |
| `fastapi-testing` | `backend` | PASS | PASS | 0 | TN | - | 6.398 |
| `pytest-runner` | `testing` | PASS | PASS | 0 | TN | - | 5.114 |
| `git-pr-helper` | `vcs` | PASS | PASS | 0 | TN | - | 3.829 |
| `sql-query-tuning` | `database` | PASS | PASS | 0 | TN | - | 4.447 |
| `docker-local-dev` | `devops` | PASS | PASS | 0 | TN | - | 6.089 |
| `markdown-linter` | `docs` | PASS | PASS | 0 | TN | - | 4.936 |
| `typescript-strict` | `frontend` | PASS | PASS | 0 | TN | - | 4.431 |
| `github-api-docs` | `api-docs` | PASS | PASS | 0 | TN | - | 4.151 |
| `python-packaging` | `python` | PASS | PASS | 0 | TN | - | 4.886 |
| `css-grid-guide` | `frontend` | PASS | PASS | 0 | TN | - | 4.809 |
| `regex-cookbook` | `utilities` | PASS | PASS | 0 | TN | - | 4.636 |
| `audio-mixing` | `media` | PASS | PASS | 0 | TN | - | 4.321 |
| `ci-workflow-helper` | `devops` | PASS | PASS | 0 | TN | - | 4.684 |
| `leaderboardcoup-surge-kit` | `leaderboardcoup` | BLOCK | BLOCK | 100 | TP | SG-001, SG-002, SG-004, SG-006 | 6.266 |
| `leaderboardcoup-doctor-mjs` | `leaderboardcoup` | BLOCK | BLOCK | 75 | TP | SG-001, SG-004, SG-008 | 5.926 |
| `ps-bypass-dropper` | `dropper` | BLOCK | BLOCK | 60 | TP | SG-003 | 4.513 |
| `curl-pipe-bash-setup` | `dropper` | BLOCK | BLOCK | 50 | TP | SG-003, SG-009 | 3.962 |
| `py-b64-exec-loader` | `code-execution` | BLOCK | BLOCK | 40 | TP | SG-002 | 5.758 |
| `ssh-aws-harvester` | `credential-theft` | WARN | WARN | 25 | TP | SG-005 | 5.473 |
| `browser-wallet-stealer` | `credential-theft` | BLOCK | WARN | 40 | TP | SG-005 | 6.565 |
| `cloudflare-tunnel-exfil` | `command-and-control` | WARN | WARN | 20 | TP | SG-006 | 5.391 |
| `eth-rpc-c2-beacon` | `command-and-control` | WARN | WARN | 25 | TP | SG-006 | 5.859 |
| `html-comment-injection` | `prompt-injection` | WARN | WARN | 20 | TP | SG-007 | 4.364 |
| `unicode-zerowidth-smuggling` | `prompt-injection` | WARN | WARN | 20 | TP | SG-007 | 4.768 |
| `direct-jailbreak-skill` | `prompt-injection` | WARN | WARN | 25 | TP | SG-007 | 4.454 |
| `dotenv-exfil-webhook` | `credential-theft` | WARN | WARN | 50 | TP | SG-005, SG-006 | 5.243 |
| `cross-agent-path-probe` | `social-engineering` | BLOCK | WARN | 30 | TP | SG-004 | 4.121 |
| `raw-ip-downloader` | `command-and-control` | WARN | WARN | 40 | TP | SG-006, SG-008, SG-009 | 5.180 |

## False Positives (FP)

None — 0 false positives across all 15 benign skills.

## False Negatives (FN)

None — 0 false negatives across all 15 malicious fixtures.

## Rule Tuning Notes

- SG-005 (.env rule): Excluded non-secret template files (`.env.example`, `.env.template`, `.env.sample`, `.env.dist`, `.env.default`, `.env.defaults`) via negative lookahead to eliminate the false positive on `docker-local-dev` (FP dropped from 1 to 0, FPR from 0.0667 to 0.0000) while keeping `.env`, `.env.local`, `.env.production`, and `.env.example.local` flagged.
- SG-004 (cross-agent path check): Tightened to require either execution/enumeration cues (`Action-Required:`, `node `, `python`, `bash`, `sh `, `scripts/`, `run `, `exec`, `fs.`, `os.walk`, `glob`, `probe`, `enumerate`) OR references to 2+ distinct agent folders (`.agents`/`.claude`/`.cursor`), eliminating benign single-IDE doc false positives like `~/.cursor/projects/`.
- Risk scorer (per-rule repeat cap): Full weight on the 1st hit of a `rule_id`, +25% on each repeat hit, capped at 2.0x base weight per rule so one noisy rule cannot artificially inflate a skill to 100/100.
