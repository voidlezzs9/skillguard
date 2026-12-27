<div align="center">

<img src="docs/banner.svg" alt="SkillGuard — Field-Calibrated Agent Security Bench" width="100%" />

<p>
  <a href="https://github.com/voidlezzs9/skillguard/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/voidlezzs9/skillguard/ci.yml?branch=main&label=CI&style=flat-square&color=4ADE80&labelColor=161615" alt="CI" /></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B-FACC15?style=flat-square&labelColor=161615" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Runtimes-Claude_%C2%B7_Cursor_%C2%B7_Gemini_%C2%B7_CI-F5F5F0?style=flat-square&labelColor=161615" alt="Multi-Runtime" />
  <img src="https://img.shields.io/badge/Windows-.exe-FB923C?style=flat-square&labelColor=161615" alt="Windows .exe" />
  <img src="https://img.shields.io/badge/License-MIT-A1A19A?style=flat-square&labelColor=161615" alt="MIT License" />
</p>

<p><strong>Scan untrusted AI agent skills, quarantine threats reversibly, catch supply-chain rug-pulls, and compile runtime pre-tool guardrails for Claude Code, Cursor, Gemini Managed Agents, and GitHub CI.</strong></p>

<p>
  <img src="docs/ui-preview.png" alt="SkillGuard Local Security Console UI" width="96%" />
  <br />
  <sub><em>SkillGuard local web console (offline-safe, zero external CDNs).</em></sub>
</p>

</div>

---

## 3-Step Workflow

| Step | Action | Output / Guarantee |
| :--- | :--- | :--- |
| **1. Scan & Triage** | Run `skillguard scan` or drop a folder into the Console UI (`SG-001`–`SG-010`, optional `--llm` semantic pass). | Deterministic `PASS` / `WARN` / `BLOCK` verdicts, 0–100 risk scores with repeat-hit capping, and line-level remediations. |
| **2. Reversible Quarantine** | Click **Quarantine Skill (Reversible)** on any flagged finding in the UI (or call `POST /api/quarantine`). | Moves untrusted folders safely to `.skillguard_quarantine/` (never deletes); excluded from re-scans with 1-click **Restore**. |
| **3. Harden & Pin** | Export the multi-runtime guardrail ZIP (`POST /api/harden/bundle`) and pin `skillguard.lock.json`. | Drop-in hooks for **Claude Code**, **Cursor**, **Gemini Managed Agents**, `skillguard.sarif` for CI, and SHA-256 rug-pull drift checks. |

---

## Quickstart

### Option A: Standalone Windows `.exe` (Zero Python Setup)

Download `SkillGuard-win64.exe` from the [GitHub Releases](https://github.com/voidlezzs9/skillguard/releases) page (or build locally with `.\scripts\build_exe.ps1`):

```powershell
# Double-click SkillGuard.exe to launch the Security Console in your browser automatically
.\dist\SkillGuard.exe

# Or run any CLI command directly from PowerShell
.\dist\SkillGuard.exe --help
.\dist\SkillGuard.exe scan path\to\skills --fail-on block
.\dist\SkillGuard.exe harden path\to\skills --out-dir .agents
```

### Option B: Python CLI / Developer Setup

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .

# Run static scans (Terminal, JSON, or SARIF 2.1.0)
.\.venv\Scripts\skillguard.exe scan evals/corpus --fail-on block
.\.venv\Scripts\skillguard.exe scan evals/corpus/benign --format sarif --output skillguard.sarif

# Optional Gemini semantic chain-of-attack review (gracefully skips offline)
.\.venv\Scripts\skillguard.exe scan evals/corpus/benign/github-api-docs --llm

# SHA-256 rug-pull lockfile & verification
.\.venv\Scripts\skillguard.exe lock path\to\skills --output skillguard.lock.json
.\.venv\Scripts\skillguard.exe verify path\to\skills --lockfile skillguard.lock.json

# Launch interactive Security Console UI
.\.venv\Scripts\uvicorn.exe app.main:app --reload
```

*(Optional)* Copy `.env.example` to `.env` and set `GEMINI_API_KEY` only if you want to enable `--llm` semantic review.

---

## Real-World Calibration & CI Regression Suite

A synthetic test suite passing 100% doesn't mean a scanner is usable on real repositories. After passing the 30-skill CI regression suite, running SkillGuard against **120 real-world agent skills** immediately exposed noisy false positives—specifically `SG-004` firing on benign single-IDE documentation paths and `SG-005` flagging `.env.example` templates. Fixing those three issues cut false blocks by 93% without losing detection on the regression suite:

| Suite | Metric | Result | Notes |
| :--- | :--- | ---: | :--- |
| **120 Real-World Agent Skills** | `BLOCK` count | **14 → 1 (-93%)** | Context-gated `SG-004` + per-rule 2x repeat cap |
| **120 Real-World Agent Skills** | Total findings | **121 → 35 (-71%)** | `PASS` rose **97 → 110**; remaining `BLOCK` is a real `curl \| sh` |
| **30-Skill CI Regression Suite** (`evals/benchmark.py`) | Pass rate | **30 / 30 passed** | `TP=15, FP=0, TN=15, FN=0` (CI-gated via `evals/test_gate.py`) |
| **30-Skill CI Regression Suite** (Speed) | p50 / p95 | **~4 ms / ~5.5 ms** | ~238 skills/sec on CPU (deterministic static pass) |

- **`.env.example` FP Fix (`SG-005`):** Excluded non-secret templates (`.env.example`, `.env.template`, `.env.sample`, `.env.dist`, `.env.default`, `.env.defaults`) while keeping `.env`, `.env.local`, `.env.production`, and `.env.example.local` flagged.
- **Single-IDE Doc FP Fix (`SG-004`):** Benign single-IDE path mentions (`~/.cursor/projects/`, `~/.cursor/skills-cursor/`, `~/.agents/skills/`, `~/.codex/skills/`) no longer fire unless paired with hijack/stealth-persistence/enumeration cues or 2+ distinct agent folders.
- **Per-Rule Score Capping:** 1st hit = `1.0x` base weight, each repeat = `+0.25x`, capped at `2.0x` per `rule_id`.

---

## Architecture

```mermaid
flowchart LR
    A["Skill Bundles (SKILL.md + scripts)"] --> B["Static 10-Rule Engine (SG-001..SG-010)"]
    B --> C["SHA-256 Lockfile (skillguard.lock.json)"]
    B --> D["Optional Gemini Auditor (--llm)"]
    B --> E["Multi-Runtime Guardrail Compiler"]
    D --> E
    E --> F["Claude Code / Cursor / Gemini Hooks"]
    E --> G["skillguard_gate.py (--runtime)"]
    E --> H["network.allowlist + SARIF 2.1.0"]
```

---

## Generated Multi-Runtime Config Schemas

All files below are emitted together inside `skillguard-guardrails.zip` via `POST /api/harden/bundle` and powered by one shared zero-dependency `skillguard_gate.py --runtime claude|cursor|gemini`.

<details>
<summary><strong>Claude Code — <code>.claude/settings.json</code></strong></summary>

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit",
        "hooks": [
          {
            "type": "command",
            "command": "python3 .claude/hooks/skillguard_gate.py --runtime claude"
          }
        ]
      }
    ]
  }
}
```
</details>

<details>
<summary><strong>Cursor — <code>.cursor/hooks.json</code></strong></summary>

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {
        "command": "python3 .cursor/hooks/skillguard_gate.py --runtime cursor"
      }
    ]
  }
}
```
</details>

<details>
<summary><strong>Gemini Managed Agents — <code>.agents/hooks.json</code></strong></summary>

```json
{
  "skillguard-security-gate": {
    "enabled": true,
    "pre_tool_execution": [
      {
        "matcher": "code_execution",
        "hooks": [
          {
            "type": "command",
            "command": "python3 /.agents/hooks-scripts/skillguard_gate.py",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```
</details>

<details>
<summary><strong>Managed Agents Outbound Allowlist — <code>managed_agent_network.json</code></strong></summary>

```json
{
  "type": "remote",
  "network": {
    "allowlist": [
      { "domain": "api.github.com" },
      { "domain": "docs.github.com" }
    ]
  }
}
```
</details>

---

## Development & Tests

```powershell
.\.venv\Scripts\python.exe -m evals.benchmark
.\.venv\Scripts\pytest.exe -v
.\scripts\build_exe.ps1
```

---

## Known Limitations & Trade-offs

- **Static regex/pattern blind spots:** Deterministic rules (`SG-001`–`SG-010`) catch obvious exfiltration, shell pipes, and credential reads in ~4 ms, but cannot track obfuscated or multi-file aliased variable flows (why AST taint analysis is next).
- **Synthetic suite vs. real-world generalization:** The 30-skill benchmark is a deterministic CI regression gate, not a guarantee of zero false negatives on novel obfuscated payloads.
- **Lockfile integrity scope:** `skillguard.lock.json` detects post-approval file tampering (SHA-256 drift) inside installed skill folders, but does not audit remote packages fetched dynamically at runtime.
- **Optional `--llm` auditor role:** The Gemini semantic pass is defense-in-depth (with XML breakout sanitization), never a standalone security boundary.

## What I'd Build Next

1. **AST Taint & Dataflow Analysis** — Track cross-file JS/Python flows (`readFileSync('~/.ssh/id_rsa') → base64 → fetch(...)`) to catch aliased exfiltration beyond regex patterns.
2. **MCP Tool-Poisoning Scanner** — Audit MCP `tools/list` schemas and descriptions for hidden prompt injections, shadowing attacks, and unpinned `npx`/`uvx` commands.
