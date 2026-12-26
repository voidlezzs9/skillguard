"""Core scanning engine: discovery, SHA-256 tree hashing, scoring, and baselines."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import yaml

from scanner.models import Finding, ScanSummary, SkillReport, Verdict
from scanner.rules import SKIP_HASH_DIRS, scan_skill_directory

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 40,
    "HIGH": 20,
    "MEDIUM": 10,
    "LOW": 3,
}

DISCOVERY_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        ".pytest_cache",
        ".skillguard_quarantine",
    }
)


def _find_skill_md(directory: Path) -> Path | None:
    """Return path to SKILL.md (case-insensitive) directly inside directory."""
    try:
        for entry in directory.iterdir():
            if entry.is_file() and entry.name.lower() == "skill.md":
                return entry
    except OSError:
        return None
    return None


def discover_skills(root: Path) -> list[Path]:
    """Discover skill folders under root.

    - If root itself contains SKILL.md, returns [root.resolve()].
    - Otherwise recursively finds directories containing SKILL.md without
      descending into already-matched skill directories or ignored dirs.
    """
    resolved = root.resolve()
    if not resolved.exists() or not resolved.is_dir():
        return []

    if _find_skill_md(resolved) is not None:
        return [resolved]

    skills: list[Path] = []
    stack: list[Path] = [resolved]

    while stack:
        current = stack.pop()
        try:
            subdirs = sorted(
                (
                    p
                    for p in current.iterdir()
                    if p.is_dir()
                    and not p.is_symlink()
                    and p.name.lower() not in DISCOVERY_SKIP_DIRS
                ),
                key=lambda p: p.name.lower(),
            )
        except OSError:
            continue

        to_push: list[Path] = []
        for subdir in subdirs:
            if _find_skill_md(subdir) is not None:
                skills.append(subdir)
            else:
                to_push.append(subdir)
        stack.extend(reversed(to_push))

    skills.sort(key=lambda p: p.as_posix().lower())
    return skills


def compute_tree_hash(skill_dir: Path) -> tuple[str, int]:
    """Compute a deterministic SHA-256 tree hash for a skill folder.

    Hashes sorted relative POSIX paths together with exact file byte sizes and
    content SHA-256 digests. Includes bundled node_modules/ so tampering inside
    vendored packages is caught; excludes .git, __pycache__, and .pytest_cache.
    """
    resolved = skill_dir.resolve()
    files: list[tuple[str, Path]] = []

    for dirpath, dirnames, filenames in os.walk(resolved, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d.lower() not in SKIP_HASH_DIRS
        )
        base = Path(dirpath)
        for fname in sorted(filenames):
            fpath = base / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel = fpath.relative_to(resolved).as_posix()
            files.append((rel, fpath))

    files.sort(key=lambda item: item[0])

    tree_hasher = hashlib.sha256()
    for rel, fpath in files:
        file_hasher = hashlib.sha256()
        file_size = 0
        with fpath.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                file_size += len(chunk)
                file_hasher.update(chunk)
        record = f"{rel}\0{file_size}\0{file_hasher.hexdigest()}\n"
        tree_hasher.update(record.encode("utf-8"))

    return tree_hasher.hexdigest(), len(files)


def _extract_skill_name(skill_dir: Path) -> str:
    """Derive skill name from SKILL.md YAML frontmatter, falling back to dir name."""
    skill_md = _find_skill_md(skill_dir)
    if skill_md is None:
        return skill_dir.name
    try:
        text = skill_md.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return skill_dir.name

    body = text[1:] if text.startswith("\ufeff") else text
    lines = body.splitlines()
    if lines and lines[0].strip() == "---":
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                try:
                    parsed = yaml.safe_load("\n".join(lines[1:idx]))
                except yaml.YAMLError:
                    break
                if isinstance(parsed, dict):
                    name = parsed.get("name")
                    if isinstance(name, str) and name.strip():
                        return name.strip()
                break
    return skill_dir.name


def calculate_risk_score(findings: list[Finding]) -> tuple[int, Verdict]:
    """Compute capped 0-100 risk score and verdict from findings.

    Base weights: CRITICAL=40, HIGH=20, MEDIUM=10, LOW=3.
    Per-rule diminishing repeat cap: full weight on the 1st hit, +25% on each
    additional hit of the same rule_id, capped at 2.0x base weight per rule.
    Verdicts: BLOCK if score >= 60 or any CRITICAL; WARN if score >= 20; else PASS.
    """
    counts_by_rule: dict[str, int] = {}
    weight_by_rule: dict[str, int] = {}

    for finding in findings:
        rid = finding.rule_id
        counts_by_rule[rid] = counts_by_rule.get(rid, 0) + 1
        sev_weight = SEVERITY_WEIGHTS.get(finding.severity, 0)
        if sev_weight > weight_by_rule.get(rid, 0):
            weight_by_rule[rid] = sev_weight

    total_score = 0.0
    for rid, count in counts_by_rule.items():
        base = weight_by_rule[rid]
        multiplier = min(2.0, 1.0 + 0.25 * (count - 1))
        total_score += base * multiplier

    score = min(100, int(round(total_score)))
    has_critical = any(f.severity == "CRITICAL" for f in findings)

    if has_critical or score >= 60:
        verdict: Verdict = "BLOCK"
    elif score >= 20:
        verdict = "WARN"
    else:
        verdict = "PASS"

    return score, verdict


def load_baseline(baseline_path: Path | None) -> set[str]:
    """Load suppressed finding fingerprints from a baseline JSON file."""
    if baseline_path is None:
        return set()
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return {str(item) for item in data}
    if isinstance(data, dict):
        for key in ("suppressed", "fingerprints", "baseline"):
            val = data.get(key)
            if isinstance(val, list):
                return {str(item) for item in val}
    raise ValueError(f"Unsupported baseline JSON format in {baseline_path}")


def scan_skill(
    skill_dir: Path,
    suppressed_fingerprints: set[str] | None = None,
) -> tuple[SkillReport, int]:
    """Scan a single skill directory and return (SkillReport, suppressed_count)."""
    resolved = skill_dir.resolve()
    skill_name = _extract_skill_name(resolved)
    tree_hash, _ = compute_tree_hash(resolved)
    raw_findings, extracted_domains = scan_skill_directory(resolved)

    suppressed = suppressed_fingerprints or set()
    active_findings: list[Finding] = []
    suppressed_count = 0

    for finding in raw_findings:
        if suppressed and finding.fingerprint(skill_name) in suppressed:
            suppressed_count += 1
        else:
            active_findings.append(finding)

    risk_score, verdict = calculate_risk_score(active_findings)
    report = SkillReport(
        skill_name=skill_name,
        path=resolved.as_posix(),
        sha256_tree_hash=tree_hash,
        risk_score=risk_score,
        verdict=verdict,
        findings=active_findings,
        extracted_domains=extracted_domains,
    )
    return report, suppressed_count


def scan_path(
    target_path: Path,
    baseline_path: Path | None = None,
) -> ScanSummary:
    """Discover and scan all skills under target_path."""
    resolved = target_path.resolve()
    suppressed = load_baseline(baseline_path)
    skill_dirs = discover_skills(resolved)

    reports: list[SkillReport] = []
    severity_counts: dict[str, int] = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
    }
    passed = warned = blocked = 0
    total_findings = 0
    total_suppressed = 0

    for sdir in skill_dirs:
        report, suppressed_count = scan_skill(sdir, suppressed_fingerprints=suppressed)
        reports.append(report)
        total_suppressed += suppressed_count
        total_findings += len(report.findings)

        if report.verdict == "PASS":
            passed += 1
        elif report.verdict == "WARN":
            warned += 1
        else:
            blocked += 1

        for finding in report.findings:
            severity_counts[finding.severity] = (
                severity_counts.get(finding.severity, 0) + 1
            )

    return ScanSummary(
        scanned_path=resolved.as_posix(),
        total_skills=len(reports),
        passed=passed,
        warned=warned,
        blocked=blocked,
        total_findings=total_findings,
        suppressed_findings=total_suppressed,
        severity_counts=severity_counts,
        skills=reports,
    )
