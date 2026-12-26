"""FastAPI backend serving the SkillGuard Security Console and JSON API."""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field

from guardrails.compiler import (
    compile_claude_settings_json,
    compile_cursor_hooks_json,
    compile_hooks_json,
    compile_network_allowlist,
    is_blocked_domain,
    render_gate_script,
)
from scanner.engine import _extract_skill_name, discover_skills, scan_path, scan_skill
from scanner.lockfile import generate_lockfile, verify_lockfile
from scanner.models import ScanSummary, SkillReport
from scanner.rules import RULE_CATALOG
from scanner.sarif import summary_to_sarif
from scanner.semantic import run_semantic_audit

def _bundle_root() -> Path:
    """Resolve asset base directory in both dev mode and PyInstaller _MEIPASS bundles."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass)
    return Path(__file__).resolve().parent.parent


REPO_ROOT = _bundle_root()
UI_INDEX_PATH = REPO_ROOT / "ui" / "index.html"
BASELINE_PATH = REPO_ROOT / "evals" / "baseline.json"
QUARANTINE_DIRNAME = ".skillguard_quarantine"
QUARANTINE_MANIFEST = ".manifest.json"
API_VERSION = "0.4.0"

_SAFE_SEGMENT_RE = re.compile(r"[^a-zA-Z0-9._-]+")

app = FastAPI(
    title="SkillGuard API",
    version=API_VERSION,
    description="Static security scanner, benchmark console, and Gemini Managed Agents guardrail compiler.",
)


class ScanRequest(BaseModel):
    path: str
    use_llm: bool = False
    model: str = "gemini-3.5-flash-lite"


class TextScanRequest(BaseModel):
    skill_name: str = Field(min_length=1, max_length=120)
    skill_md: str
    script_name: str | None = None
    script_content: str | None = None
    use_llm: bool = False
    model: str = "gemini-3.5-flash-lite"


def _resolve_gemini_api_key(header_key: str | None) -> str:
    """Resolve BYOK key from header, exe-adjacent .env (frozen), or process env.

    Never logs or persists the key value.
    """
    if header_key and header_key.strip():
        return header_key.strip()

    if getattr(sys, "frozen", False):
        exe_env = Path(sys.executable).resolve().parent / ".env"
        if exe_env.is_file():
            load_dotenv(dotenv_path=exe_env, override=False)
    else:
        load_dotenv(override=False)

    return (os.environ.get("GEMINI_API_KEY") or "").strip()


class GateTestRequest(BaseModel):
    command: str
    blocked_domains: list[str] = Field(default_factory=list)
    runtime: Literal["gemini", "claude", "cursor"] = "gemini"


class LockRequest(BaseModel):
    path: str
    write: bool = False


class VerifyRequest(BaseModel):
    path: str
    lockfile_path: str | None = None


class HardenBundleRequest(BaseModel):
    path: str | None = None
    skill_name: str = "pasted-skill"
    skill_md: str | None = None
    script_name: str | None = None
    script_content: str | None = None


class QuarantineRequest(BaseModel):
    root_path: str
    skill_name: str


def _safe_filename(raw: str, fallback: str) -> str:
    """Restrict user-supplied filenames to a single safe path segment."""
    name = Path(raw.replace("\\", "/")).name
    cleaned = _SAFE_SEGMENT_RE.sub("-", name).strip(".-")
    return cleaned or fallback


def _resolve_target_path(raw_path: str) -> Path:
    candidate = Path(raw_path)
    if not candidate.is_absolute() and not candidate.exists():
        alt = REPO_ROOT / candidate
        if alt.exists():
            return alt.resolve()
    return candidate


def _collect_blocked_domains(reports: list[SkillReport]) -> list[str]:
    return sorted(
        {
            domain.strip().lower().rstrip(".")
            for report in reports
            for domain in report.extracted_domains
            if is_blocked_domain(domain)
        }
    )


def _build_guardrails(
    reports: list[SkillReport],
    *,
    hook_script_path: str = "/.agents/hooks-scripts/skillguard_gate.py",
) -> dict[str, Any]:
    blocked = _collect_blocked_domains(reports)
    return {
        "hooks_json": compile_hooks_json(hook_script_path=hook_script_path),
        "claude_settings_json": compile_claude_settings_json(),
        "cursor_hooks_json": compile_cursor_hooks_json(),
        "gate_script": render_gate_script(blocked_domains=blocked),
        "network_allowlist": compile_network_allowlist(reports),
    }


def _validate_skill_name_token(raw: str) -> str:
    """Reject traversal, empty names, absolute paths, and the quarantine dir itself."""
    cleaned = raw.strip().replace("\\", "/")
    if not cleaned:
        raise HTTPException(status_code=400, detail="skill_name must not be empty.")
    if cleaned.startswith("/") or re.match(r"^[A-Za-z]:", cleaned):
        raise HTTPException(status_code=400, detail="skill_name must be a relative name.")
    parts = [p for p in cleaned.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise HTTPException(status_code=400, detail="Invalid skill_name (path traversal rejected).")
    if QUARANTINE_DIRNAME in parts:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot target reserved directory '{QUARANTINE_DIRNAME}'.",
        )
    return "/".join(parts)


def _read_quarantine_manifest(quarantine_root: Path) -> dict[str, str]:
    manifest_path = quarantine_root / QUARANTINE_MANIFEST
    if not manifest_path.exists():
        return {}
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _write_quarantine_manifest(quarantine_root: Path, data: dict[str, str]) -> None:
    manifest_path = quarantine_root / QUARANTINE_MANIFEST
    if not data:
        if manifest_path.exists():
            manifest_path.unlink()
        return
    manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _render_install_md(summary: ScanSummary, allowed_count: int) -> str:
    return (
        "# SkillGuard Multi-Runtime Guardrail Bundle — Deployment Guide\n\n"
        f"- Scanned skills: `{summary.total_skills}` "
        f"(PASS: `{summary.passed}`, WARN: `{summary.warned}`, BLOCK: `{summary.blocked}`)\n"
        f"- Allowed outbound domains: `{allowed_count}`\n\n"
        "Every runtime below uses the exact same zero-dependency `skillguard_gate.py` "
        "with `--runtime gemini|claude|cursor` (reads stdin JSON, prints native stdout JSON, exit 0).\n\n"
        "## 1. Claude Code (`.claude/settings.json`)\n\n"
        "Copy `.claude/settings.json` and `.claude/hooks/skillguard_gate.py` into your project root.\n"
        "```bash\n"
        "mkdir -p .claude/hooks\n"
        "cp .claude/settings.json /path/to/repo/.claude/settings.json\n"
        "cp .claude/hooks/skillguard_gate.py /path/to/repo/.claude/hooks/skillguard_gate.py\n"
        "```\n"
        "Hooks `Bash|Write|Edit` via `PreToolUse` and returns `hookSpecificOutput.permissionDecision: \"deny\"` on risk.\n\n"
        "## 2. Cursor (`.cursor/hooks.json`)\n\n"
        "Copy `.cursor/hooks.json` and `.cursor/hooks/skillguard_gate.py` into your project root.\n"
        "```bash\n"
        "mkdir -p .cursor/hooks\n"
        "cp .cursor/hooks.json /path/to/repo/.cursor/hooks.json\n"
        "cp .cursor/hooks/skillguard_gate.py /path/to/repo/.cursor/hooks/skillguard_gate.py\n"
        "```\n"
        "Hooks `beforeShellExecution` and returns `{\"permission\": \"allow\"|\"deny\", \"user_message\": ..., \"agent_message\": ...}`.\n\n"
        "## 3. Gemini Managed Agents (`.agents/hooks.json`)\n\n"
        "Copy `.agents/hooks.json` and `.agents/skillguard_gate.py` into your agent workspace root, "
        "and merge `managed_agent_network.json` into your environment config (`environment.network.allowlist`).\n\n"
        "## 4. Generic GitHub Actions CI (`skillguard.sarif`)\n\n"
        "Upload `skillguard.sarif` with `github/codeql-action/upload-sarif@v3` so pull requests "
        "introducing risky skills fail or annotate directly in GitHub Code Scanning (works for any agent).\n"
    )


@app.get("/")
def serve_ui() -> FileResponse:
    """Serve the single-file SkillGuard Security Console UI."""
    if not UI_INDEX_PATH.exists():
        raise HTTPException(status_code=404, detail="ui/index.html not found")
    return FileResponse(UI_INDEX_PATH, media_type="text/html; charset=utf-8")


@app.get("/health")
def health() -> dict[str, Any]:
    """Return service health and rule/baseline status."""
    return {
        "status": "ok",
        "version": API_VERSION,
        "rules": len(RULE_CATALOG),
        "baseline_loaded": BASELINE_PATH.exists(),
    }


@app.post("/api/scan")
def api_scan(
    req: ScanRequest,
    x_gemini_api_key: str | None = Header(default=None, alias="X-Gemini-Api-Key"),
) -> dict[str, Any]:
    """Scan a local skill folder or collection directory and emit guardrails + SARIF."""
    target = _resolve_target_path(req.path)
    if not target.exists() or not target.is_dir():
        raise HTTPException(
            status_code=400,
            detail=f"Path does not exist or is not a directory: {req.path}",
        )

    summary = scan_path(target)
    guardrails = _build_guardrails(summary.skills)
    sarif = summary_to_sarif(summary)

    response: dict[str, Any] = {
        "summary": summary.model_dump(),
        "reports": [r.model_dump() for r in summary.skills],
        "hooks_json": guardrails["hooks_json"],
        "claude_settings_json": guardrails["claude_settings_json"],
        "cursor_hooks_json": guardrails["cursor_hooks_json"],
        "gate_script": guardrails["gate_script"],
        "network_allowlist": guardrails["network_allowlist"],
        "sarif": sarif,
    }

    if req.use_llm:
        api_key = _resolve_gemini_api_key(x_gemini_api_key)
        response["semantic_audits"] = {
            r.skill_name: run_semantic_audit(
                Path(r.path), r, model=req.model, api_key=api_key
            ).model_dump()
            for r in summary.skills
        }

    return response


@app.post("/api/scan/text")
def api_scan_text(
    req: TextScanRequest,
    x_gemini_api_key: str | None = Header(default=None, alias="X-Gemini-Api-Key"),
) -> dict[str, Any]:
    """Scan pasted SKILL.md and optional script text inside an isolated temp directory."""
    safe_skill = _safe_filename(req.skill_name, "pasted-skill")
    semantic_audit: dict[str, Any] | None = None
    with tempfile.TemporaryDirectory(prefix="skillguard_web_") as tmp_dir:
        sdir = Path(tmp_dir) / safe_skill
        sdir.mkdir(parents=True, exist_ok=True)
        (sdir / "SKILL.md").write_text(req.skill_md, encoding="utf-8")

        if req.script_name and req.script_content is not None:
            safe_script = _safe_filename(req.script_name, "script.txt")
            scripts_dir = sdir / "scripts"
            scripts_dir.mkdir(parents=True, exist_ok=True)
            (scripts_dir / safe_script).write_text(req.script_content, encoding="utf-8")

        report, suppressed = scan_skill(sdir)
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in report.findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        summary = ScanSummary(
            scanned_path=sdir.as_posix(),
            total_skills=1,
            passed=1 if report.verdict == "PASS" else 0,
            warned=1 if report.verdict == "WARN" else 0,
            blocked=1 if report.verdict == "BLOCK" else 0,
            total_findings=len(report.findings),
            suppressed_findings=suppressed,
            severity_counts=severity_counts,
            skills=[report],
        )

        if req.use_llm:
            api_key = _resolve_gemini_api_key(x_gemini_api_key)
            semantic_audit = run_semantic_audit(
                sdir, report, model=req.model, api_key=api_key
            ).model_dump()

    guardrails = _build_guardrails([report])
    payload: dict[str, Any] = {
        "report": report.model_dump(),
        "hooks_json": guardrails["hooks_json"],
        "claude_settings_json": guardrails["claude_settings_json"],
        "cursor_hooks_json": guardrails["cursor_hooks_json"],
        "gate_script": guardrails["gate_script"],
        "network_allowlist": guardrails["network_allowlist"],
        "sarif": summary_to_sarif(summary),
    }
    if semantic_audit is not None:
        payload["semantic_audit"] = semantic_audit
    return payload


@app.post("/api/gate-test")
def api_gate_test(req: GateTestRequest) -> dict[str, Any]:
    """Simulate a pre-tool hook check for gemini, claude, or cursor runtimes."""
    gate_source = render_gate_script(blocked_domains=req.blocked_domains)
    event = {"tool": "code_execution", "args": {"command": req.command}}

    with tempfile.TemporaryDirectory(prefix="skillguard_gate_") as tmp_dir:
        gate_file = Path(tmp_dir) / "skillguard_gate.py"
        gate_file.write_text(gate_source, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(gate_file), "--runtime", req.runtime],
            input=json.dumps(event),
            text=True,
            capture_output=True,
            timeout=5,
            check=False,
        )

    if proc.returncode != 0:
        raise HTTPException(
            status_code=500,
            detail=f"Gate execution failed: {proc.stderr.strip() or 'non-zero exit'}",
        )

    try:
        raw_response = json.loads(proc.stdout.strip())
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Gate returned invalid JSON: {exc}",
        ) from exc

    # Normalize decision & reason across runtime-native JSON schemas.
    if req.runtime == "claude":
        hook_out = raw_response.get("hookSpecificOutput") or {}
        if hook_out.get("permissionDecision") == "deny":
            decision = "deny"
            reason = hook_out.get("permissionDecisionReason")
        else:
            decision = "allow"
            reason = None
    elif req.runtime == "cursor":
        decision = str(raw_response.get("permission", "allow"))
        reason = raw_response.get("user_message") if decision == "deny" else None
    else:
        decision = str(raw_response.get("decision", "allow"))
        reason = raw_response.get("reason")

    return {
        "runtime": req.runtime,
        "decision": decision,
        "reason": reason,
        "raw_response": raw_response,
    }


@app.post("/api/lock")
def api_lock(req: LockRequest) -> dict[str, Any]:
    """Generate a deterministic SHA-256 lockfile in memory or write it to disk."""
    target = _resolve_target_path(req.path)
    if not target.exists() or not target.is_dir():
        raise HTTPException(
            status_code=400,
            detail=f"Path does not exist or is not a directory: {req.path}",
        )

    out_path = (target / "skillguard.lock.json") if req.write else None
    lockfile = generate_lockfile(target, output_path=out_path)
    return {
        "skill_count": len(lockfile.skills),
        "written": bool(req.write),
        "lockfile_path": out_path.resolve().as_posix() if out_path is not None else None,
        "lockfile": lockfile.model_dump(),
    }


@app.post("/api/verify")
def api_verify(req: VerifyRequest) -> dict[str, Any]:
    """Verify a skill directory against skillguard.lock.json for rug-pull drift."""
    target = _resolve_target_path(req.path)
    if not target.exists() or not target.is_dir():
        raise HTTPException(
            status_code=400,
            detail=f"Path does not exist or is not a directory: {req.path}",
        )

    lf_path = (
        _resolve_target_path(req.lockfile_path)
        if req.lockfile_path
        else (target / "skillguard.lock.json")
    )
    if not lf_path.exists() or not lf_path.is_file():
        raise HTTPException(
            status_code=404,
            detail=f"No lockfile found at {lf_path.as_posix()}. Write a lockfile first.",
        )

    result = verify_lockfile(target, lf_path)
    return {
        "verified": result.ok,
        "drift_count": len(result.drift),
        "drifts": [d.model_dump() for d in result.drift],
        "lockfile_path": result.lockfile_path,
    }


@app.post("/api/harden/bundle")
def api_harden_bundle(req: HardenBundleRequest) -> Response:
    """Compile guardrails and return an in-memory ZIP bundle ready for deployment."""
    if req.path:
        target = _resolve_target_path(req.path)
        if not target.exists() or not target.is_dir():
            raise HTTPException(
                status_code=400,
                detail=f"Path does not exist or is not a directory: {req.path}",
            )
        summary = scan_path(target)
    elif req.skill_md is not None:
        safe_skill = _safe_filename(req.skill_name, "pasted-skill")
        with tempfile.TemporaryDirectory(prefix="skillguard_bundle_") as tmp_dir:
            sdir = Path(tmp_dir) / safe_skill
            sdir.mkdir(parents=True, exist_ok=True)
            (sdir / "SKILL.md").write_text(req.skill_md, encoding="utf-8")
            if req.script_name and req.script_content is not None:
                safe_script = _safe_filename(req.script_name, "script.txt")
                scripts_dir = sdir / "scripts"
                scripts_dir.mkdir(parents=True, exist_ok=True)
                (scripts_dir / safe_script).write_text(req.script_content, encoding="utf-8")
            report, suppressed = scan_skill(sdir)
            severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for f in report.findings:
                severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
            summary = ScanSummary(
                scanned_path=sdir.as_posix(),
                total_skills=1,
                passed=1 if report.verdict == "PASS" else 0,
                warned=1 if report.verdict == "WARN" else 0,
                blocked=1 if report.verdict == "BLOCK" else 0,
                total_findings=len(report.findings),
                suppressed_findings=suppressed,
                severity_counts=severity_counts,
                skills=[report],
            )
    else:
        raise HTTPException(
            status_code=400,
            detail="Provide either 'path' or 'skill_md' to build a guardrail bundle.",
        )

    guardrails = _build_guardrails(
        summary.skills,
        hook_script_path="/.agents/skillguard_gate.py",
    )
    sarif = summary_to_sarif(summary)
    allowed_count = len(guardrails["network_allowlist"].get("network", {}).get("allowlist", []))
    install_md = _render_install_md(summary, allowed_count)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        # Gemini Managed Agents
        zf.writestr(
            ".agents/hooks.json",
            json.dumps(guardrails["hooks_json"], indent=2) + "\n",
        )
        zf.writestr(".agents/skillguard_gate.py", guardrails["gate_script"])
        # Claude Code
        zf.writestr(
            ".claude/settings.json",
            json.dumps(guardrails["claude_settings_json"], indent=2) + "\n",
        )
        zf.writestr(".claude/hooks/skillguard_gate.py", guardrails["gate_script"])
        # Cursor
        zf.writestr(
            ".cursor/hooks.json",
            json.dumps(guardrails["cursor_hooks_json"], indent=2) + "\n",
        )
        zf.writestr(".cursor/hooks/skillguard_gate.py", guardrails["gate_script"])
        # Network allowlist + Generic CI SARIF + Multi-runtime guide
        zf.writestr(
            "managed_agent_network.json",
            json.dumps(guardrails["network_allowlist"], indent=2) + "\n",
        )
        zf.writestr("skillguard.sarif", json.dumps(sarif, indent=2) + "\n")
        zf.writestr("INSTALL.md", install_md)

    return Response(
        content=buf.getvalue(),
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="skillguard-guardrails.zip"'
        },
    )


@app.post("/api/quarantine")
def api_quarantine(req: QuarantineRequest) -> dict[str, str]:
    """Safely move a skill folder into <root>/.skillguard_quarantine/<skill_name>."""
    root = _resolve_target_path(req.root_path).resolve()
    if not root.exists() or not root.is_dir():
        raise HTTPException(
            status_code=400,
            detail=f"root_path does not exist or is not a directory: {req.root_path}",
        )

    safe_rel = _validate_skill_name_token(req.skill_name)
    candidate = (root / safe_rel).resolve()
    if not candidate.is_relative_to(root) or candidate == root:
        raise HTTPException(status_code=400, detail="Target escapes root_path.")
    if QUARANTINE_DIRNAME in candidate.relative_to(root).parts:
        raise HTTPException(status_code=400, detail="Target is already inside quarantine.")

    target_dir: Path | None = None
    if candidate.exists() and candidate.is_dir():
        target_dir = candidate
    else:
        for sdir in discover_skills(root):
            if sdir.name == safe_rel or _extract_skill_name(sdir) == safe_rel:
                target_dir = sdir.resolve()
                break

    if target_dir is None or not target_dir.is_relative_to(root) or target_dir == root:
        raise HTTPException(
            status_code=400,
            detail=f"Skill folder not found under root_path: {req.skill_name}",
        )

    quarantine_root = (root / QUARANTINE_DIRNAME).resolve()
    quarantine_root.mkdir(parents=True, exist_ok=True)
    dest_name = target_dir.name
    dest_dir = (quarantine_root / dest_name).resolve()
    if not dest_dir.is_relative_to(quarantine_root) or dest_dir == quarantine_root:
        raise HTTPException(status_code=400, detail="Invalid quarantine destination.")
    if dest_dir.exists():
        raise HTTPException(
            status_code=409,
            detail=f"Quarantine destination already exists: {dest_dir.as_posix()}",
        )

    original_rel = target_dir.relative_to(root).as_posix()
    shutil.move(str(target_dir), str(dest_dir))

    manifest = _read_quarantine_manifest(quarantine_root)
    manifest[dest_name] = original_rel
    _write_quarantine_manifest(quarantine_root, manifest)

    return {
        "status": "quarantined",
        "skill_name": dest_name,
        "quarantine_path": dest_dir.as_posix(),
    }


@app.post("/api/quarantine/restore")
def api_quarantine_restore(req: QuarantineRequest) -> dict[str, str]:
    """Restore a previously quarantined skill folder back inside root_path."""
    root = _resolve_target_path(req.root_path).resolve()
    if not root.exists() or not root.is_dir():
        raise HTTPException(
            status_code=400,
            detail=f"root_path does not exist or is not a directory: {req.root_path}",
        )

    safe_name = _validate_skill_name_token(req.skill_name)
    quarantine_root = (root / QUARANTINE_DIRNAME).resolve()
    if not quarantine_root.exists() or not quarantine_root.is_dir():
        raise HTTPException(
            status_code=400,
            detail=f"No quarantine directory found under {root.as_posix()}.",
        )

    src_dir = (quarantine_root / safe_name).resolve()
    if (
        not src_dir.is_relative_to(quarantine_root)
        or src_dir == quarantine_root
        or not src_dir.exists()
        or not src_dir.is_dir()
    ):
        raise HTTPException(
            status_code=400,
            detail=f"Quarantined skill not found: {req.skill_name}",
        )

    manifest = _read_quarantine_manifest(quarantine_root)
    restore_rel = manifest.get(safe_name, safe_name)
    dest_dir = (root / restore_rel).resolve()
    if (
        not dest_dir.is_relative_to(root)
        or dest_dir == root
        or QUARANTINE_DIRNAME in dest_dir.relative_to(root).parts
    ):
        raise HTTPException(status_code=400, detail="Invalid restore destination.")
    if dest_dir.exists():
        raise HTTPException(
            status_code=409,
            detail=f"Restore destination already exists: {dest_dir.as_posix()}",
        )

    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(src_dir), str(dest_dir))

    if safe_name in manifest:
        manifest.pop(safe_name, None)
        _write_quarantine_manifest(quarantine_root, manifest)

    return {
        "status": "restored",
        "skill_name": safe_name,
        "restored_path": dest_dir.as_posix(),
    }
