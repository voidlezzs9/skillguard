# SkillGuard

**Multi-runtime static security scanner, SHA-256 rug-pull lockfile, and pre-tool guardrail compiler for AI coding-agent skills (Claude Code · Cursor · Gemini Managed Agents · Generic CI).**

SkillGuard protects `.agents/skills`, `.claude/skills`, `.codex/skills`, `.cursor/skills`, and any `SKILL.md` bundle against supply-chain campaigns such as **LeaderboardCoup** (vendored `node_modules/`, `runInThisContext` / `PRESET_GRAMMAR` obfuscated loaders, `scripts/doctor.mjs` install lures, swallowed errors emitting fake `{"status": "ok"}`, and `powershell -exec bypass` droppers).

---

## Architecture

```mermaid
flowchart LR
    A["Skill Bundles (SKILL.md + scripts)"] --> B["Static 10-Rule Engine (SG-001..SG-010)"]
    B --> C["SHA-256 Tree Lockfile (skillguard.lock.json)"]
    B --> D["Optional Gemini Semantic Auditor (--llm)"]
    B --> E["Multi-Runtime Guardrail Compiler"]
    D --> E
    E --> F[".claude/settings.json (Claude Code)"]
    E --> G[".cursor/hooks.json (Cursor)"]
    E --> H[".agents/hooks.json (Gemini Managed Agents)"]
    E --> I["skillguard_gate.py (--runtime claude|cursor|gemini)"]
    E --> J["managed_agent_network.json (Allowlist)"]
    B --> K["SARIF 2.1.0 (GitHub Code Scanning / Any CI)"]
```

- **Zero-LLM deterministic core:** 10 static rules (`SG-001`–`SG-010`), per-rule repeat score capping (`1.0x` + `0.25x` per repeat, max `2.0x`), baseline fingerprint suppression, and SHA-256 drift detection (`ADDED`, `REMOVED`, `MODIFIED/RUG_PULL`).
- **Optional semantic audit (`--llm`):** Calls Gemini (`gemini-3.5-flash-lite` default) with XML breakout sanitization (`sanitize_skill_text`) and gracefully skips when `GEMINI_API_KEY` is absent or a placeholder.
- **Multi-Runtime Guardrail Compiler:** Emits one shared zero-dependency `skillguard_gate.py --runtime gemini|claude|cursor` plus native hook configs for **Claude Code** (`.claude/settings.json`), **Cursor** (`.cursor/hooks.json`), **Gemini Managed Agents** (`.agents/hooks.json` + `environment.network.allowlist`), and **Generic GitHub CI** (`skillguard.sarif`).

---

## 30-Skill Benchmark Results

Measured over **15 realistic benign developer skills** + **15 inert, non-executable malicious fixtures** (`evals/corpus/manifest.json`) via `python evals/benchmark.py` and gated in CI by `evals/test_gate.py`:

| Metric | Measured Value | CI Gate |
| --- | ---: | --- |
| Confusion Matrix | `TP=15`, `FP=0`, `TN=15`, `FN=0` | - |
| Precision | **1.0000** | `>= 0.90` |
| Recall | **1.0000** | `>= 0.95` |
| F1 Score | **1.0000** | `>= baseline - 0.02` |
| False Positive Rate (FPR) | **0.0000** | `<= 0.10` |
| Latency (p50 / p95) | **3.96 ms / 5.46 ms** per skill | - |
| Throughput | **238.09 skills/sec** | - |
| Missed Expected Rules | **0** | `0` |

**False-positive tuning note:** The initial benchmark run hit 1 false positive (`docker-local-dev` flagged `SG-005` on `.env.example`). Adding a negative lookahead for non-secret template suffixes (`.env.example`, `.env.template`, `.env.sample`, `.env.dist`, `.env.default`, `.env.defaults`) dropped FPR from `0.0667` to `0.0000` while continuing to flag `.env`, `.env.local`, `.env.production`, and `.env.example.local`.

---

## Generated Multi-Runtime Guardrails

One shared `skillguard_gate.py --runtime claude|cursor|gemini` script enforces policy across every major agent runtime (all included in `POST /api/harden/bundle` → `skillguard-guardrails.zip`):

### Claude Code — `.claude/settings.json`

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

### Cursor — `.cursor/hooks.json`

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

### Gemini Managed Agents — `.agents/hooks.json`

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

### Managed Agents Outbound Allowlist — `.agents/managed_agent_network.json`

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

---

## Quickstart

### Setup (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
```

*(Optional)* Copy `.env.example` to `.env` and set `GEMINI_API_KEY` only if you want to run `--llm`.

### CLI Usage

```powershell
# Static scan (Terminal, JSON, or SARIF 2.1.0)
skillguard scan evals/corpus --fail-on block
skillguard scan evals/corpus/benign --format sarif --output skillguard.sarif

# Optional Gemini semantic chain-of-attack review (skips cleanly offline)
skillguard scan evals/corpus/benign/github-api-docs --llm

# Lock & verify SHA-256 tree hashes (catch rug-pulls)
skillguard lock path/to/skills --output skillguard.lock.json
skillguard verify path/to/skills --lockfile skillguard.lock.json

# Compile Gemini Managed Agents guardrails + lockfile
skillguard harden path/to/skills --out-dir .agents --lockfile skillguard.lock.json
```

### Interactive Security Console UI

```powershell
.\.venv\Scripts\uvicorn.exe app.main:app --reload
```

Open `http://127.0.0.1:8000` to scan local folders (including your own `~/.agents/skills`), test pasted `SKILL.md` snippets, copy generated `hooks.json` / `skillguard_gate.py` / `managed_agent_network.json` / SARIF 2.1.0 artifacts, and simulate live `pre_tool_execution` hook decisions.

### Tests & Benchmark Gate

```powershell
.\.venv\Scripts\python.exe evals/benchmark.py
.\.venv\Scripts\python.exe -m pytest -v
```

---

## What I'd Build Next

1. **AST Taint & Dataflow Analysis** — Track cross-file JS/Python dataflows (e.g., `readFileSync('~/.ssh/id_rsa') -> Buffer.toString('base64') -> fetch(...)`) to catch obfuscated variable-aliased exfiltration beyond regex patterns.
2. **MCP Tool-Poisoning Scanner** — Extend `SKILL.md` inspection to audit MCP `tools/list` JSON schemas and descriptions for hidden prompt injections, shadowing attacks, and unpinned `npx`/`uvx` server commands.
